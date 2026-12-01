import hashlib
import os

import pytest

from crypto.errors import DecryptionError
from crypto.filevault import (
    FORMAT_VERSION,
    FILE_ID_BYTES,
    LEGACY_FORMAT_VERSION,
    _derive_file_key,
    _header_aad,
    decrypt_file,
    decrypt_file_bytes,
    encrypt_file,
    encrypt_file_bytes,
)
from crypto.aead import NONCE_BYTES, _encrypt_with_nonce
from crypto.manifest import load_manifest
from crypto.kem import MLKEM
from crypto.vault import FileVault


def test_encrypt_file_blob_layout_and_round_trip():
    kem = MLKEM("ML-KEM-768")
    public_key, secret_key = kem.generate_keypair()

    blob = encrypt_file_bytes(public_key, b"quantum vault file", "ML-KEM-768")

    assert blob[0] == FORMAT_VERSION
    assert len(blob) >= 1 + FILE_ID_BYTES + 1088 + 12 + 16
    assert decrypt_file_bytes(secret_key, blob, "ML-KEM-768") == b"quantum vault file"


def test_file_id_is_authenticated_and_checked():
    kem = MLKEM("ML-KEM-768")
    public_key, secret_key = kem.generate_keypair()
    file_id = b"file-id-for-test"
    assert len(file_id) == FILE_ID_BYTES

    blob = encrypt_file_bytes(public_key, b"bound file", file_id=file_id)
    assert blob[1:1 + FILE_ID_BYTES] == file_id
    assert decrypt_file_bytes(secret_key, blob, file_id=file_id) == b"bound file"
    with pytest.raises(DecryptionError, match="does not match"):
        decrypt_file_bytes(secret_key, blob, file_id=b"wrong-file-id!!!")

    modified = bytearray(blob)
    modified[1] ^= 0x01
    with pytest.raises(DecryptionError):
        decrypt_file_bytes(secret_key, bytes(modified))


def test_legacy_v1_blob_remains_decryptable(monkeypatch):
    import crypto.filevault as filevault

    class StubKEM:
        def __init__(self, _variant):
            pass

        def decapsulate(self, _secret_key, _ciphertext):
            return b"legacy shared secret"

    monkeypatch.setattr(filevault, "MLKEM", StubKEM)
    kem_ciphertext = b"k" * 768
    nonce = b"n" * NONCE_BYTES
    key = _derive_file_key(b"legacy shared secret", nonce)
    encrypted = _encrypt_with_nonce(
        key,
        nonce,
        b"legacy plaintext",
        _header_aad(LEGACY_FORMAT_VERSION, kem_ciphertext),
    )
    blob = bytes((LEGACY_FORMAT_VERSION,)) + kem_ciphertext + encrypted

    assert decrypt_file_bytes(b"s" * 1632, blob) == b"legacy plaintext"


def test_encrypt_file_uses_fresh_kem_ciphertext_and_nonce():
    kem = MLKEM("ML-KEM-768")
    public_key, _ = kem.generate_keypair()

    first = encrypt_file_bytes(public_key, b"same data")
    second = encrypt_file_bytes(public_key, b"same data")

    assert first != second


def test_tampered_file_fails():
    kem = MLKEM("ML-KEM-768")
    public_key, secret_key = kem.generate_keypair()
    blob = bytearray(encrypt_file_bytes(public_key, b"secret"))
    blob[-1] ^= 0x01

    with pytest.raises(DecryptionError):
        decrypt_file_bytes(secret_key, bytes(blob))


def test_wrong_recipient_fails():
    kem = MLKEM("ML-KEM-768")
    public_key, _ = kem.generate_keypair()
    _, wrong_secret_key = kem.generate_keypair()
    blob = encrypt_file_bytes(public_key, b"secret")

    with pytest.raises(DecryptionError):
        decrypt_file_bytes(wrong_secret_key, blob)


def test_encrypt_and_decrypt_file_paths(tmp_path):
    kem = MLKEM("ML-KEM-768")
    public_key, secret_key = kem.generate_keypair()
    source = tmp_path / "source.bin"
    encrypted = tmp_path / "source.bin.qv"
    decrypted = tmp_path / "source.bin.dec"
    source.write_bytes(b"filesystem round trip")

    encrypt_file(source, public_key, encrypted)
    assert encrypted.read_bytes()[0] == FORMAT_VERSION

    decrypt_file(encrypted, secret_key, decrypted)
    assert decrypted.read_bytes() == b"filesystem round trip"
    assert os.stat(encrypted).st_mode & 0o777 == 0o600


def test_file_vault_add_get_round_trip_and_manifest_hash(tmp_path):
    kem = MLKEM("ML-KEM-768")
    public_key, secret_key = kem.generate_keypair()
    source = tmp_path / "source.bin"
    source.write_bytes(b"manifest-backed file")
    vault = FileVault(tmp_path / "vault")

    entry = vault.add(source, public_key)
    blob_path = vault.files_dir / f"{entry.file_id}.qv"
    assert blob_path.exists()
    assert entry.size == source.stat().st_size
    assert load_manifest(vault.manifest_path)[entry.file_id] == entry

    restored_path = vault.get(entry.file_id, secret_key)
    assert restored_path.read_bytes() == source.read_bytes()
    assert hashlib.sha256(restored_path.read_bytes()).digest() == hashlib.sha256(
        source.read_bytes()
    ).digest()
    assert os.stat(restored_path).st_mode & 0o777 == 0o600


def test_filevault_list_and_delete(tmp_path):
    kem = MLKEM("ML-KEM-768")
    public_key, _ = kem.generate_keypair()
    source = tmp_path / "source.bin"
    source.write_bytes(b"delete me")
    vault = FileVault(tmp_path / "vault")

    entry = vault.add(source, public_key)

    assert vault.list() == [entry]
    assert vault.delete(entry.file_id) == entry
    assert vault.list() == []
    assert not (vault.files_dir / f"{entry.file_id}.qv").exists()


def test_filevault_nonce_never_repeats_in_10000_encryptions(monkeypatch):
    import crypto.filevault as filevault

    class StubKEM:
        def __init__(self, _variant):
            pass

        def encapsulate(self, _public_key):
            return b"k" * 1088, b"test shared secret"

    monkeypatch.setattr(filevault, "MLKEM", StubKEM)
    nonce_start = 1 + FILE_ID_BYTES + 1088
    nonces = {
        encrypt_file_bytes(b"public key", b"sample", "ML-KEM-768")[
            nonce_start:nonce_start + NONCE_BYTES
        ]
        for _ in range(10_000)
    }

    assert len(nonces) == 10_000
