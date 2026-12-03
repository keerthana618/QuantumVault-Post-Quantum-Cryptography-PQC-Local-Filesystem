"""QuantumVault file encryption envelope.

Blob layout:
    version 3 byte | file ID (16 bytes) | ML-KEM ciphertext | plaintext size
    (8 bytes) | nonce prefix (4 bytes) | repeated chunk records

Each chunk record contains an 8-byte counter followed by AES-GCM ciphertext
and its 16-byte tag. The nonce is the 4-byte per-file prefix plus the
8-byte counter. Version 1 and version 2 blobs remain decryptable.
"""

from __future__ import annotations

import io
import os
from pathlib import Path
import struct
import tempfile
from typing import BinaryIO, Union

from .aead import (
    AESGCM,
    NONCE_BYTES,
    TAG_BYTES,
    _encrypt_with_nonce,
    decrypt as aes_decrypt,
)
from .errors import (
    CryptoError,
    DecryptionError,
    DecapsulationError,
    InvalidKeyError,
)
from .kdf import hkdf_sha256
from .kem import MLKEM


VERSION_BYTES = 1
LEGACY_FORMAT_VERSION = 1
PREVIOUS_FORMAT_VERSION = 2
FORMAT_VERSION = 3
FILE_ID_BYTES = 16
FILE_KEY_INFO = b"quantumvault-file-key-v1"
CHUNK_KEY_INFO = b"quantumvault-file-chunk-key-v1"
CHUNK_SIZE = 1024 * 1024
CHUNK_COUNTER_BYTES = 8
NONCE_PREFIX_BYTES = NONCE_BYTES - CHUNK_COUNTER_BYTES
_CT_BY_VARIANT = {
    "ML-KEM-512": 768,
    "ML-KEM-768": 1088,
    "ML-KEM-1024": 1568,
}
_VARIANT_BY_PK_LENGTH = {
    800: "ML-KEM-512",
    1184: "ML-KEM-768",
    1568: "ML-KEM-1024",
}
_VARIANT_BY_CT_LENGTH = {length: variant for variant, length in _CT_BY_VARIANT.items()}
_VARIANT_BY_SK_LENGTH = {
    1632: "ML-KEM-512",
    2400: "ML-KEM-768",
    3168: "ML-KEM-1024",
}


def _variant_for_public_key(public_key: bytes) -> str:
    return _VARIANT_BY_PK_LENGTH.get(len(public_key), "ML-KEM-768")


def _header_aad(version: int, kem_ciphertext: bytes, file_id: bytes = b"") -> bytes:
    return bytes((version,)) + file_id + kem_ciphertext


def _check_file_id(file_id: bytes | bytearray | memoryview | None) -> bytes:
    if file_id is None:
        return os.urandom(FILE_ID_BYTES)
    if not isinstance(file_id, (bytes, bytearray, memoryview)):
        raise TypeError(f"file_id must be bytes, got {type(file_id).__name__}.")
    file_id = bytes(file_id)
    if len(file_id) != FILE_ID_BYTES:
        raise ValueError(f"file_id must be exactly {FILE_ID_BYTES} bytes.")
    return file_id


def _derive_file_key(shared_secret: bytes, nonce: bytes) -> bytes:
    return hkdf_sha256(
        shared_secret,
        salt=nonce,
        info=FILE_KEY_INFO,
        length=32,
    )


def _derive_chunk_key(shared_secret: bytes, file_id: bytes, nonce_prefix: bytes) -> bytes:
    return hkdf_sha256(
        shared_secret,
        salt=file_id + nonce_prefix,
        info=CHUNK_KEY_INFO,
        length=32,
    )


def _read_exact(stream: BinaryIO, size: int, message: str) -> bytes:
    chunks = bytearray()
    while len(chunks) < size:
        chunk = stream.read(size - len(chunks))
        if not chunk:
            raise DecryptionError(message)
        chunks.extend(chunk)
    return bytes(chunks)


def _read_source_chunk(stream: BinaryIO, size: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < size:
        chunk = stream.read(size - len(chunks))
        if not chunk:
            break
        chunks.extend(chunk)
    if len(chunks) != size:
        raise ValueError("Source file changed size while being encrypted.")
    return bytes(chunks)


def encrypt_file_stream(
    public_key: bytes,
    source: BinaryIO,
    destination: BinaryIO,
    total_size: int,
    variant: str | None = None,
    file_id: bytes | bytearray | memoryview | None = None,
) -> None:
    """Encrypt a seekable-size source incrementally into the version-3 format."""
    if isinstance(total_size, bool) or not isinstance(total_size, int) or not 0 <= total_size < 2**64:
        raise ValueError("total_size must be an integer between 0 and 2^64 - 1.")
    file_id = _check_file_id(file_id)
    selected_variant = variant or _variant_for_public_key(bytes(public_key))
    kem_ciphertext, shared_secret = MLKEM(selected_variant).encapsulate(bytes(public_key))
    nonce_prefix = os.urandom(NONCE_PREFIX_BYTES)
    size_bytes = struct.pack(">Q", total_size)
    header = (
        bytes((FORMAT_VERSION,))
        + file_id
        + kem_ciphertext
        + size_bytes
        + nonce_prefix
    )
    file_key = _derive_chunk_key(shared_secret, file_id, nonce_prefix)
    cipher = AESGCM(file_key)
    destination.write(header)

    chunk_count = max(1, (total_size + CHUNK_SIZE - 1) // CHUNK_SIZE)
    bytes_remaining = total_size
    for counter in range(chunk_count):
        chunk_size = min(CHUNK_SIZE, bytes_remaining)
        plaintext = _read_source_chunk(source, chunk_size)
        counter_bytes = struct.pack(">Q", counter)
        nonce = nonce_prefix + counter_bytes
        aad = header + counter_bytes
        encrypted = cipher.encrypt(nonce, plaintext, aad)
        destination.write(counter_bytes)
        destination.write(encrypted)
        bytes_remaining -= chunk_size

    if source.read(1):
        raise ValueError("Source file changed size while being encrypted.")


def decrypt_file_stream(
    secret_key: bytes,
    source: BinaryIO,
    destination: BinaryIO,
    variant: str | None = None,
    file_id: bytes | bytearray | memoryview | None = None,
) -> int:
    """Authenticate and decrypt version-3 chunks; return the plaintext size."""
    version = _read_exact(source, VERSION_BYTES, "Encrypted file is truncated.")[0]
    if version != FORMAT_VERSION:
        raise DecryptionError(f"Unsupported streaming vault format version: {version}.")

    secret_key = bytes(secret_key)
    if variant is not None:
        if variant not in _CT_BY_VARIANT:
            raise DecryptionError(f"Unsupported ML-KEM variant: {variant}.")
        selected_variant = variant
    else:
        selected_variant = _VARIANT_BY_SK_LENGTH.get(len(secret_key))
        if selected_variant is None:
            raise DecryptionError("Encrypted file KEM variant cannot be inferred from the secret key.")
    kem_ciphertext_length = _CT_BY_VARIANT[selected_variant]

    embedded_file_id = _read_exact(source, FILE_ID_BYTES, "Encrypted file is truncated.")
    if file_id is not None:
        try:
            expected_file_id = _check_file_id(file_id)
        except (TypeError, ValueError) as exc:
            raise DecryptionError("Expected file ID is invalid.") from exc
        if embedded_file_id != expected_file_id:
            raise DecryptionError("Encrypted file ID does not match the requested file.")
    kem_ciphertext = _read_exact(source, kem_ciphertext_length, "Encrypted file is truncated.")
    size_bytes = _read_exact(source, 8, "Encrypted file is truncated.")
    total_size = struct.unpack(">Q", size_bytes)[0]
    nonce_prefix = _read_exact(source, NONCE_PREFIX_BYTES, "Encrypted file is truncated.")
    header = (
        bytes((version,))
        + embedded_file_id
        + kem_ciphertext
        + size_bytes
        + nonce_prefix
    )

    try:
        shared_secret = MLKEM(selected_variant).decapsulate(secret_key, kem_ciphertext)
    except (InvalidKeyError, DecapsulationError, CryptoError) as exc:
        raise DecryptionError("Could not decapsulate the encrypted file key.") from exc

    cipher = AESGCM(_derive_chunk_key(shared_secret, embedded_file_id, nonce_prefix))
    chunk_count = max(1, (total_size + CHUNK_SIZE - 1) // CHUNK_SIZE)
    bytes_remaining = total_size
    for expected_counter in range(chunk_count):
        counter_bytes = _read_exact(
            source,
            CHUNK_COUNTER_BYTES,
            "Encrypted file is missing a chunk.",
        )
        if counter_bytes != struct.pack(">Q", expected_counter):
            raise DecryptionError("Encrypted file chunk counter is invalid.")
        chunk_size = min(CHUNK_SIZE, bytes_remaining)
        encrypted = _read_exact(
            source,
            chunk_size + TAG_BYTES,
            "Encrypted file chunk is truncated.",
        )
        nonce = nonce_prefix + counter_bytes
        try:
            plaintext = cipher.decrypt(nonce, encrypted, header + counter_bytes)
        except Exception as exc:
            raise DecryptionError("Encrypted file chunk authentication failed.") from exc
        destination.write(plaintext)
        bytes_remaining -= chunk_size

    if source.read(1):
        raise DecryptionError("Encrypted file contains unexpected trailing data.")
    return total_size


def encrypt_file_bytes(
    public_key: bytes,
    plaintext: bytes,
    variant: str | None = None,
    file_id: bytes | bytearray | memoryview | None = None,
) -> bytes:
    """Encrypt bytes for an ML-KEM public key and return the final vault blob."""
    plaintext = bytes(plaintext)
    destination = io.BytesIO()
    encrypt_file_stream(
        bytes(public_key),
        io.BytesIO(plaintext),
        destination,
        len(plaintext),
        variant,
        file_id,
    )
    return destination.getvalue()


def decrypt_file_bytes(
    secret_key: bytes,
    blob: bytes,
    variant: str | None = None,
    file_id: bytes | bytearray | memoryview | None = None,
) -> bytes:
    """Authenticate and decrypt a final vault blob."""
    secret_key = bytes(secret_key)
    blob = bytes(blob)

    if len(blob) < VERSION_BYTES + 768 + NONCE_BYTES + TAG_BYTES:
        raise DecryptionError("Encrypted file is too short to be a valid QuantumVault blob.")
    version = blob[0]
    if version == FORMAT_VERSION:
        plaintext = io.BytesIO()
        decrypt_file_stream(secret_key, io.BytesIO(blob), plaintext, variant, file_id)
        return plaintext.getvalue()
    if version not in (LEGACY_FORMAT_VERSION, PREVIOUS_FORMAT_VERSION):
        raise DecryptionError(f"Unsupported vault format version: {blob[0]}.")
    header_file_id_length = FILE_ID_BYTES if version == PREVIOUS_FORMAT_VERSION else 0
    if len(blob) < VERSION_BYTES + header_file_id_length + 768 + NONCE_BYTES + TAG_BYTES:
        raise DecryptionError("Encrypted file is too short to be a valid QuantumVault blob.")

    if variant is not None:
        if variant not in _CT_BY_VARIANT:
            raise DecryptionError(f"Unsupported ML-KEM variant: {variant}.")
        selected_variant = variant
        kem_ciphertext_length = _CT_BY_VARIANT[selected_variant]
    else:
        selected_variant = _VARIANT_BY_SK_LENGTH.get(len(secret_key))
        if selected_variant is None:
            raise DecryptionError("Encrypted file KEM variant cannot be inferred from the secret key.")
        kem_ciphertext_length = _CT_BY_VARIANT[selected_variant]

    start = VERSION_BYTES
    embedded_file_id = blob[start:start + header_file_id_length]
    if file_id is not None:
        try:
            expected_file_id = _check_file_id(file_id)
        except (TypeError, ValueError) as exc:
            raise DecryptionError("Expected file ID is invalid.") from exc
        if embedded_file_id != expected_file_id:
            raise DecryptionError("Encrypted file ID does not match the requested file.")
    start += header_file_id_length
    kem_ciphertext = blob[start:start + kem_ciphertext_length]
    nonce = blob[start + kem_ciphertext_length:start + kem_ciphertext_length + NONCE_BYTES]
    encrypted = blob[start + kem_ciphertext_length + NONCE_BYTES:]

    if len(kem_ciphertext) != kem_ciphertext_length:
        raise DecryptionError("Encrypted file is truncated.")

    try:
        shared_secret = MLKEM(selected_variant).decapsulate(secret_key, kem_ciphertext)
    except (InvalidKeyError, DecapsulationError, CryptoError) as exc:
        raise DecryptionError("Could not decapsulate the encrypted file key.") from exc

    file_key = _derive_file_key(shared_secret, nonce)
    aad = _header_aad(version, kem_ciphertext, embedded_file_id)
    try:
        return aes_decrypt(file_key, nonce + encrypted, aad)
    except DecryptionError:
        raise
    except Exception as exc:
        raise DecryptionError("Encrypted file authentication failed.") from exc


def encrypt_file(
    source: Union[bytes, bytearray, memoryview, str, os.PathLike],
    recipient_or_plaintext: Union[bytes, bytearray, memoryview, str, os.PathLike],
    destination: str | os.PathLike | None = None,
    variant: str | None = None,
    file_id: bytes | bytearray | memoryview | None = None,
) -> bytes:
    """Encrypt bytes or a filesystem path.

    Byte form: ``encrypt_file(public_key, plaintext, variant=...)``.
    Path form: ``encrypt_file(input_path, public_key, output_path, variant=...)``.
    """
    if isinstance(source, (bytes, bytearray, memoryview)):
        public_key = bytes(source)
        if isinstance(recipient_or_plaintext, (str, os.PathLike)):
            plaintext = Path(recipient_or_plaintext).read_bytes()
        else:
            plaintext = bytes(recipient_or_plaintext)
        blob = encrypt_file_bytes(public_key, plaintext, variant, file_id)
        if destination is not None:
            Path(destination).write_bytes(blob)
            os.chmod(destination, 0o600)
        return blob

    input_path = Path(source)
    public_key = bytes(recipient_or_plaintext)
    output_path = Path(destination) if destination is not None else input_path.with_suffix(input_path.suffix + ".qv")
    output_path.parent.mkdir(parents=True, exist_ok=True)
    temp_path: str | None = None
    try:
        with input_path.open("rb") as source_file, tempfile.NamedTemporaryFile(
            mode="wb",
            dir=output_path.parent,
            prefix=f".{output_path.name}.",
            suffix=".tmp",
            delete=False,
        ) as encrypted_file:
            temp_path = encrypted_file.name
            os.chmod(temp_path, 0o600)
            encrypt_file_stream(
                public_key,
                source_file,
                encrypted_file,
                input_path.stat().st_size,
                variant,
                file_id,
            )
            encrypted_file.flush()
            os.fsync(encrypted_file.fileno())
        os.replace(temp_path, output_path)
        os.chmod(output_path, 0o600)
        return output_path.read_bytes()
    finally:
        if temp_path is not None and os.path.exists(temp_path):
            os.unlink(temp_path)


def decrypt_file(
    source: Union[bytes, bytearray, memoryview, str, os.PathLike],
    secret_or_blob: Union[bytes, bytearray, memoryview, str, os.PathLike],
    destination: str | os.PathLike | None = None,
    variant: str | None = None,
    file_id: bytes | bytearray | memoryview | None = None,
) -> bytes:
    """Decrypt bytes or a filesystem path."""
    if isinstance(source, (bytes, bytearray, memoryview)):
        blob = (
            Path(secret_or_blob).read_bytes()
            if isinstance(secret_or_blob, (str, os.PathLike))
            else bytes(secret_or_blob)
        )
        plaintext = decrypt_file_bytes(bytes(source), blob, variant, file_id)
        if destination is not None:
            Path(destination).write_bytes(plaintext)
            os.chmod(destination, 0o600)
        return plaintext

    input_path = Path(source)
    output_path = Path(destination) if destination is not None else input_path.with_suffix(".dec")
    output_path.parent.mkdir(parents=True, exist_ok=True)
    temp_path: str | None = None
    try:
        with input_path.open("rb") as encrypted_file:
            version = encrypted_file.read(1)
            encrypted_file.seek(0)
            if version == bytes((FORMAT_VERSION,)):
                with tempfile.NamedTemporaryFile(
                    mode="wb",
                    dir=output_path.parent,
                    prefix=f".{output_path.name}.",
                    suffix=".tmp",
                    delete=False,
                ) as plaintext_file:
                    temp_path = plaintext_file.name
                    os.chmod(temp_path, 0o600)
                    decrypt_file_stream(
                        bytes(secret_or_blob),
                        encrypted_file,
                        plaintext_file,
                        variant,
                        file_id,
                    )
                    plaintext_file.flush()
                    os.fsync(plaintext_file.fileno())
                os.replace(temp_path, output_path)
                os.chmod(output_path, 0o600)
                return output_path.read_bytes()
        plaintext = decrypt_file_bytes(
            bytes(secret_or_blob),
            input_path.read_bytes(),
            variant,
            file_id,
        )
        output_path.write_bytes(plaintext)
        os.chmod(output_path, 0o600)
        return plaintext
    finally:
        if temp_path is not None and os.path.exists(temp_path):
            os.unlink(temp_path)

