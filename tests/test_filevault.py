import hashlib
import io
import os

import pytest

from crypto.errors import DecryptionError
from crypto.filevault import (
    CHUNK_COUNTER_BYTES,
    CHUNK_SIZE,
    FORMAT_VERSION,
    FILE_ID_BYTES,
    LEGACY_FORMAT_VERSION,
    PREVIOUS_FORMAT_VERSION,
    _derive_file_key,
    _header_aad,
    decrypt_file,
    decrypt_file_stream,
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


def test_previous_v2_blob_remains_decryptable(monkeypatch):
    import crypto.filevault as filevault

    class StubKEM:
        def __init__(self, _variant):
            pass

        def decapsulate(self, _secret_key, _ciphertext):
            return b"v2 shared secret"

    monkeypatch.setattr(filevault, "MLKEM", StubKEM)
    kem_ciphertext = b"k" * 768
    file_id = b"v2-file-id-test!"
    nonce = b"n" * NONCE_BYTES
    key = _derive_file_key(b"v2 shared secret", nonce)
    encrypted = _encrypt_with_nonce(
        key,
        nonce,
        b"previous format",
        _header_aad(PREVIOUS_FORMAT_VERSION, kem_ciphertext, file_id),
    )
    blob = bytes((PREVIOUS_FORMAT_VERSION,)) + file_id + kem_ciphertext + encrypted

    assert decrypt_file_bytes(b"s" * 1632, blob) == b"previous format"


def test_chunk_counters_and_authentication(monkeypatch):
    import crypto.filevault as filevault

    class StubKEM:
        def __init__(self, _variant):
            pass

        def encapsulate(self, _public_key):
            return b"k" * 1088, b"chunk test shared secret"

        def decapsulate(self, _secret_key, _ciphertext):
            return b"chunk test shared secret"

    monkeypatch.setattr(filevault, "MLKEM", StubKEM)
    monkeypatch.setattr(filevault, "CHUNK_SIZE", 4)
    plaintext = b"nine-byte"
    blob = encrypt_file_bytes(b"public key", plaintext, "ML-KEM-768")
    output = io.BytesIO()

    assert decrypt_file_stream(b"s" * 2400, io.BytesIO(blob), output) == len(plaintext)
    assert output.getvalue() == plaintext

    header_length = 1 + FILE_ID_BYTES + 1088 + 8 + 4
    second_counter = header_length + CHUNK_COUNTER_BYTES + 4 + 16
    tampered = bytearray(blob)
    tampered[second_counter + CHUNK_COUNTER_BYTES] ^= 0x01
    with pytest.raises(DecryptionError, match="authentication"):
        decrypt_file_bytes(b"s" * 2400, bytes(tampered))

    tampered_counter = bytearray(blob)
    tampered_counter[second_counter] ^= 0x01
    with pytest.raises(DecryptionError, match="counter"):
        decrypt_file_bytes(b"s" * 2400, bytes(tampered_counter))

    with pytest.raises(DecryptionError, match="truncated"):
        decrypt_file_bytes(b"s" * 2400, blob[:-1])
    with pytest.raises(DecryptionError, match="missing a chunk"):
        decrypt_file_bytes(b"s" * 2400, blob[:-CHUNK_COUNTER_BYTES - 1 - 16])


def test_empty_file_uses_authenticated_chunk():
    kem = MLKEM("ML-KEM-768")
    public_key, secret_key = kem.generate_keypair()

    blob = encrypt_file_bytes(public_key, b"")

    assert decrypt_file_bytes(secret_key, blob) == b""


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
    nonce_prefix_start = 1 + FILE_ID_BYTES + 1088 + 8
    nonces = {
        encrypt_file_bytes(b"public key", b"sample", "ML-KEM-768")[
            nonce_prefix_start:nonce_prefix_start + NONCE_BYTES - CHUNK_COUNTER_BYTES
        ]
        for _ in range(10_000)
    }

    assert len(nonces) == 10_000


def test_filevault_processes_large_file_incrementally(tmp_path, monkeypatch):
    monkeypatch.setattr("crypto.filevault.CHUNK_SIZE", 32)
    kem = MLKEM("ML-KEM-768")
    public_key, secret_key = kem.generate_keypair()
    source = tmp_path / "large.bin"
    source.write_bytes(os.urandom(32 * 8 + 7))
    vault = FileVault(tmp_path / "vault")

    entry = vault.add(source, public_key)
    restored_path = vault.get(entry.file_id, secret_key)

    assert restored_path.read_bytes() == source.read_bytes()


def test_filevault_key_rotation_rewraps_every_file(tmp_path, monkeypatch):
    monkeypatch.setattr("crypto.filevault.CHUNK_SIZE", 32)
    monkeypatch.setattr("crypto.vault.CHUNK_SIZE", 32)
    old_public, old_secret = MLKEM("ML-KEM-768").generate_keypair()
    new_public, new_secret = MLKEM("ML-KEM-768").generate_keypair()
    vault = FileVault(tmp_path / "vault")
    contents = {
        "first.bin": os.urandom(32 * 3 + 5),
        "second.bin": b"second encrypted file",
    }

    original_entries = []
    original_blobs = {}
    for name, value in contents.items():
        source = tmp_path / name
        source.write_bytes(value)
        entry = vault.add(source, old_public)
        original_entries.append(entry)
        original_blobs[entry.file_id] = (
            vault.files_dir / f"{entry.file_id}.qv"
        ).read_bytes()

    rotated = vault.rotate_keys(old_secret, new_public)

    assert [entry.file_id for entry in rotated] == [
        entry.file_id for entry in original_entries
    ]
    assert all(
        entry.blob_sha256 != old_entry.blob_sha256
        for entry, old_entry in zip(rotated, original_entries)
    )
    for entry in rotated:
        assert (
            vault.files_dir / f"{entry.file_id}.qv"
        ).read_bytes() != original_blobs[entry.file_id]
        assert vault.get(entry.file_id, new_secret).read_bytes() == contents[entry.original_name]
        with pytest.raises(DecryptionError):
            vault.get(entry.file_id, old_secret)


def test_key_rotation_staging_failure_leaves_vault_unchanged(tmp_path, monkeypatch):
    old_public, old_secret = MLKEM("ML-KEM-768").generate_keypair()
    new_public, _ = MLKEM("ML-KEM-768").generate_keypair()
    vault = FileVault(tmp_path / "vault")
    entries = []
    before = {}
    for name in ("first.bin", "second.bin"):
        source = tmp_path / name
        source.write_bytes(name.encode())
        entry = vault.add(source, old_public)
        entries.append(entry)
        before[entry.file_id] = (
            vault.files_dir / f"{entry.file_id}.qv"
        ).read_bytes()

    import crypto.vault as vault_module

    original_encrypt = vault_module.encrypt_file_stream
    calls = 0

    def fail_on_second_file(*args, **kwargs):
        nonlocal calls
        calls += 1
        if calls == 2:
            raise RuntimeError("simulated encryption failure")
        return original_encrypt(*args, **kwargs)

    monkeypatch.setattr(vault_module, "encrypt_file_stream", fail_on_second_file)
    with pytest.raises(RuntimeError, match="simulated"):
        vault.rotate_keys(old_secret, new_public)

    assert load_manifest(vault.manifest_path) == {entry.file_id: entry for entry in entries}
    for entry in entries:
        assert (
            vault.files_dir / f"{entry.file_id}.qv"
        ).read_bytes() == before[entry.file_id]
        assert vault.get(entry.file_id, old_secret).read_bytes() == entry.original_name.encode()


def test_key_rotation_manifest_failure_rolls_back_blobs(tmp_path, monkeypatch):
    old_public, old_secret = MLKEM("ML-KEM-768").generate_keypair()
    new_public, _ = MLKEM("ML-KEM-768").generate_keypair()
    vault = FileVault(tmp_path / "vault")
    source = tmp_path / "data.bin"
    source.write_bytes(b"keep old key usable")
    entry = vault.add(source, old_public)
    blob_path = vault.files_dir / f"{entry.file_id}.qv"
    old_blob = blob_path.read_bytes()
    old_manifest = vault.manifest_path.read_bytes()

    import crypto.vault as vault_module

    def fail_manifest_write(_path, _entries):
        raise OSError("simulated manifest failure")

    monkeypatch.setattr(vault_module, "save_manifest", fail_manifest_write)
    with pytest.raises(OSError, match="simulated"):
        vault.rotate_keys(old_secret, new_public)

    assert blob_path.read_bytes() == old_blob
    assert vault.manifest_path.read_bytes() == old_manifest
    assert vault.get(entry.file_id, old_secret).read_bytes() == source.read_bytes()
    assert not list(vault.files_dir.glob("*.rotate-backup"))
