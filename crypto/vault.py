"""High-level add/get workflow for a local QuantumVault directory."""

from __future__ import annotations

import hashlib
import hmac
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from uuid import UUID, uuid4

from .errors import DecryptionError
from .filevault import decrypt_file_bytes, encrypt_file_bytes
from .manifest import ManifestEntry, load_manifest, save_manifest


def _write_private_file(path: Path, contents: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temp_path: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=path.parent,
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as temporary:
            temp_path = temporary.name
            os.chmod(temp_path, 0o600)
            temporary.write(contents)
            temporary.flush()
            os.fsync(temporary.fileno())
        os.replace(temp_path, path)
        os.chmod(path, 0o600)
    finally:
        if temp_path is not None and os.path.exists(temp_path):
            os.unlink(temp_path)


class FileVault:
    """Store encrypted blobs under ``root/files`` and track them in a manifest."""

    def __init__(self, root: str | os.PathLike):
        self.root = Path(root)
        self.files_dir = self.root / "files"
        self.manifest_path = self.root / "manifest.json"

    def add(
        self,
        source: str | os.PathLike,
        public_key: bytes,
        variant: str | None = None,
    ) -> ManifestEntry:
        """Encrypt a source file, store it by random ID, and record its metadata."""
        source_path = Path(source)
        plaintext = source_path.read_bytes()
        entries = load_manifest(self.manifest_path)
        file_uuid = uuid4()
        if str(file_uuid) in entries:
            raise FileExistsError(f"Vault already contains file ID {file_uuid}.")
        blob = encrypt_file_bytes(public_key, plaintext, variant, file_uuid.bytes)
        entry = ManifestEntry(
            file_id=str(file_uuid),
            original_name=source_path.name,
            size=len(plaintext),
            created_at=datetime.now(timezone.utc).isoformat(),
            blob_sha256=hashlib.sha256(blob).hexdigest(),
        )

        self.files_dir.mkdir(parents=True, exist_ok=True)
        blob_path = self.files_dir / f"{entry.file_id}.qv"
        file_descriptor = os.open(
            blob_path,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL,
            0o600,
        )
        with os.fdopen(file_descriptor, "wb") as encrypted_file:
            encrypted_file.write(blob)
        os.chmod(blob_path, 0o600)

        entries[entry.file_id] = entry
        save_manifest(self.manifest_path, entries)
        return entry

    def get(
        self,
        file_id: str,
        secret_key: bytes,
        destination: str | os.PathLike | None = None,
        variant: str | None = None,
    ) -> Path:
        """Verify and decrypt an entry to a destination or ``root/restored``."""
        try:
            normalized_id = str(UUID(file_id))
        except (ValueError, AttributeError) as exc:
            raise DecryptionError("Requested file ID is invalid.") from exc

        entries = load_manifest(self.manifest_path)
        try:
            entry = entries[normalized_id]
        except KeyError as exc:
            raise DecryptionError(f"File ID {normalized_id} is not in the vault manifest.") from exc

        blob_path = self.files_dir / f"{normalized_id}.qv"
        try:
            blob = blob_path.read_bytes()
        except OSError as exc:
            raise DecryptionError(f"Could not read encrypted file {blob_path}: {exc}") from exc
        actual_hash = hashlib.sha256(blob).hexdigest()
        if not hmac.compare_digest(actual_hash, entry.blob_sha256):
            raise DecryptionError("Stored file blob does not match its manifest hash.")

        plaintext = decrypt_file_bytes(secret_key, blob, variant, UUID(normalized_id).bytes)
        if len(plaintext) != entry.size:
            raise DecryptionError("Decrypted file size does not match its manifest entry.")

        output_path = (
            Path(destination)
            if destination is not None
            else self.root / "restored" / entry.original_name
        )
        _write_private_file(output_path, plaintext)
        return output_path

    def list(self) -> list[ManifestEntry]:
        """Return vault entries ordered by creation time and file ID."""
        entries = load_manifest(self.manifest_path)
        return sorted(entries.values(), key=lambda entry: (entry.created_at, entry.file_id))

    def delete(self, file_id: str) -> ManifestEntry:
        """Remove a manifest entry and its encrypted blob."""
        try:
            normalized_id = str(UUID(file_id))
        except (ValueError, AttributeError) as exc:
            raise DecryptionError("Requested file ID is invalid.") from exc

        entries = load_manifest(self.manifest_path)
        try:
            entry = entries.pop(normalized_id)
        except KeyError as exc:
            raise DecryptionError(f"File ID {normalized_id} is not in the vault manifest.") from exc

        save_manifest(self.manifest_path, entries)
        blob_path = self.files_dir / f"{normalized_id}.qv"
        try:
            blob_path.unlink()
        except FileNotFoundError:
            pass
        except OSError as exc:
            raise DecryptionError(f"Could not delete encrypted file {blob_path}: {exc}") from exc
        return entry
