"""High-level add/get workflow for a local QuantumVault directory."""

from __future__ import annotations

import hashlib
import hmac
import os
import tempfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from uuid import UUID, uuid4

from .errors import DecryptionError, InvalidKeyError
from .sig import DEFAULT_VARIANT
from .filevault import (
    CHUNK_SIZE,
    FORMAT_VERSION,
    _variant_for_public_key,
    decrypt_file_bytes,
    decrypt_file_stream,
    encrypt_file_stream,
)
from .manifest import (
    ManifestEntry,
    ManifestError,
    load_manifest,
    manifest_signature_path,
    save_signed_manifest,
    verify_manifest_signature,
)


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


@dataclass(frozen=True)
class VaultVerificationReport:
    manifest_signature_valid: bool
    checked_blobs: int
    invalid_blobs: tuple[str, ...]

    @property
    def valid(self) -> bool:
        return self.manifest_signature_valid and not self.invalid_blobs


class FileVault:
    """Store encrypted blobs under ``root/files`` and track them in a manifest."""

    def __init__(
        self,
        root: str | os.PathLike,
        manifest_signing_key: bytes | None = None,
        signature_variant: str = DEFAULT_VARIANT,
    ):
        self.root = Path(root)
        self.files_dir = self.root / "files"
        self.manifest_path = self.root / "manifest.json"
        self.manifest_signing_key = manifest_signing_key
        self.signature_variant = signature_variant

    def _save_entries(self, entries: dict[str, ManifestEntry]) -> None:
        if self.manifest_signing_key is None:
            raise ManifestError("A manifest signing key is required to modify the vault.")
        save_signed_manifest(
            self.manifest_path,
            entries,
            self.manifest_signing_key,
            self.signature_variant,
        )

    def sign_manifest(self) -> None:
        """Create or replace the detached signature for the current manifest."""
        self._save_entries(load_manifest(self.manifest_path))

    def add(
        self,
        source: str | os.PathLike,
        public_key: bytes,
        variant: str | None = None,
    ) -> ManifestEntry:
        """Encrypt a source file, store it by random ID, and record its metadata."""
        source_path = Path(source)
        plaintext_size = source_path.stat().st_size
        if self.manifest_signing_key is None:
            raise ManifestError("A manifest signing key is required to modify the vault.")
        entries = load_manifest(self.manifest_path)
        file_uuid = uuid4()
        if str(file_uuid) in entries:
            raise FileExistsError(f"Vault already contains file ID {file_uuid}.")
        self.files_dir.mkdir(parents=True, exist_ok=True)
        blob_path = self.files_dir / f"{file_uuid}.qv"
        temp_path: str | None = None
        try:
            with source_path.open("rb") as source_file, tempfile.NamedTemporaryFile(
                mode="wb",
                dir=self.files_dir,
                prefix=f".{file_uuid}.",
                suffix=".tmp",
                delete=False,
            ) as encrypted_file:
                temp_path = encrypted_file.name
                os.chmod(temp_path, 0o600)
                encrypt_file_stream(
                    public_key,
                    source_file,
                    encrypted_file,
                    plaintext_size,
                    variant,
                    file_uuid.bytes,
                )
                encrypted_file.flush()
                os.fsync(encrypted_file.fileno())

            blob_hash = hashlib.sha256()
            with open(temp_path, "rb") as encrypted_file:
                while chunk := encrypted_file.read(CHUNK_SIZE):
                    blob_hash.update(chunk)
            os.link(temp_path, blob_path)
            os.unlink(temp_path)
            temp_path = None

            entry = ManifestEntry(
                file_id=str(file_uuid),
                original_name=source_path.name,
                size=plaintext_size,
                created_at=datetime.now(timezone.utc).isoformat(),
                blob_sha256=blob_hash.hexdigest(),
            )
            entries[entry.file_id] = entry
            try:
                self._save_entries(entries)
            except BaseException:
                try:
                    was_published = entry.file_id in load_manifest(self.manifest_path)
                except ManifestError:
                    was_published = True
                if not was_published:
                    blob_path.unlink(missing_ok=True)
                raise
            return entry
        finally:
            if temp_path is not None and os.path.exists(temp_path):
                os.unlink(temp_path)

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
        actual_hash = hashlib.sha256()
        try:
            with blob_path.open("rb") as encrypted_file:
                version = encrypted_file.read(1)
                encrypted_file.seek(0)
                while chunk := encrypted_file.read(CHUNK_SIZE):
                    actual_hash.update(chunk)
        except OSError as exc:
            raise DecryptionError(f"Could not read encrypted file {blob_path}: {exc}") from exc
        if not hmac.compare_digest(actual_hash.hexdigest(), entry.blob_sha256):
            raise DecryptionError("Stored file blob does not match its manifest hash.")

        output_path = (
            Path(destination)
            if destination is not None
            else self.root / "restored" / entry.original_name
        )
        if version != bytes((FORMAT_VERSION,)):
            try:
                blob = blob_path.read_bytes()
            except OSError as exc:
                raise DecryptionError(f"Could not read encrypted file {blob_path}: {exc}") from exc
            plaintext = decrypt_file_bytes(
                secret_key,
                blob,
                variant,
                UUID(normalized_id).bytes,
            )
            if len(plaintext) != entry.size:
                raise DecryptionError("Decrypted file size does not match its manifest entry.")
            _write_private_file(output_path, plaintext)
            return output_path

        output_path.parent.mkdir(parents=True, exist_ok=True)
        temp_path: str | None = None
        try:
            with blob_path.open("rb") as encrypted_file, tempfile.NamedTemporaryFile(
                mode="wb",
                dir=output_path.parent,
                prefix=f".{output_path.name}.",
                suffix=".tmp",
                delete=False,
            ) as plaintext_file:
                temp_path = plaintext_file.name
                os.chmod(temp_path, 0o600)
                plaintext_size = decrypt_file_stream(
                    secret_key,
                    encrypted_file,
                    plaintext_file,
                    variant,
                    UUID(normalized_id).bytes,
                )
                if plaintext_size != entry.size:
                    raise DecryptionError("Decrypted file size does not match its manifest entry.")
                plaintext_file.flush()
                os.fsync(plaintext_file.fileno())
            os.replace(temp_path, output_path)
            os.chmod(output_path, 0o600)
            return output_path
        finally:
            if temp_path is not None and os.path.exists(temp_path):
                os.unlink(temp_path)

    def list(self) -> list[ManifestEntry]:
        """Return vault entries ordered by creation time and file ID."""
        entries = load_manifest(self.manifest_path)
        return sorted(entries.values(), key=lambda entry: (entry.created_at, entry.file_id))

    def delete(self, file_id: str) -> ManifestEntry:
        """Remove a manifest entry and its encrypted blob."""
        if self.manifest_signing_key is None:
            raise ManifestError("A manifest signing key is required to modify the vault.")
        try:
            normalized_id = str(UUID(file_id))
        except (ValueError, AttributeError) as exc:
            raise DecryptionError("Requested file ID is invalid.") from exc

        entries = load_manifest(self.manifest_path)
        try:
            entry = entries.pop(normalized_id)
        except KeyError as exc:
            raise DecryptionError(f"File ID {normalized_id} is not in the vault manifest.") from exc

        self._save_entries(entries)
        blob_path = self.files_dir / f"{normalized_id}.qv"
        try:
            blob_path.unlink()
        except FileNotFoundError:
            pass
        except OSError as exc:
            raise DecryptionError(f"Could not delete encrypted file {blob_path}: {exc}") from exc
        return entry

    def rotate_keys(
        self,
        old_secret_key: bytes,
        new_public_key: bytes,
        variant: str | None = None,
    ) -> list[ManifestEntry]:
        """Re-encrypt every vault blob for a new ML-KEM public key.

        Blobs are staged and verified before any current blob is replaced. If
        installation fails, already replaced blobs are restored from backups.
        """
        from .kem import MLKEM

        if self.manifest_signing_key is None:
            raise ManifestError("A manifest signing key is required to modify the vault.")
        selected_variant = variant or _variant_for_public_key(bytes(new_public_key))
        # Validate the new recipient even when this vault has no entries.
        MLKEM(selected_variant).encapsulate(bytes(new_public_key))

        entries = load_manifest(self.manifest_path)
        if not entries:
            self._save_entries(entries)
            return []

        staged: dict[str, tuple[Path, ManifestEntry]] = {}
        backups: dict[str, Path] = {}
        installed: list[str] = []
        preserve_backups: set[str] = set()
        manifest_backup: Path | None = None
        signature_backup: Path | None = None
        preserve_manifest_backup = False
        preserve_signature_backup = False
        manifest_update_started = False
        try:
            for file_id, entry in entries.items():
                blob_path = self.files_dir / f"{file_id}.qv"
                staged_path: Path | None = None
                plaintext_path: Path | None = None
                try:
                    actual_hash = hashlib.sha256()
                    with blob_path.open("rb") as encrypted_file:
                        version = encrypted_file.read(1)
                        encrypted_file.seek(0)
                        while chunk := encrypted_file.read(CHUNK_SIZE):
                            actual_hash.update(chunk)
                    if not hmac.compare_digest(actual_hash.hexdigest(), entry.blob_sha256):
                        raise DecryptionError(
                            f"Stored file blob {file_id} does not match its manifest hash."
                        )

                    with tempfile.NamedTemporaryFile(
                        mode="wb",
                        dir=self.files_dir,
                        prefix=f".{file_id}.rotate-plain.",
                        suffix=".tmp",
                        delete=False,
                    ) as plaintext_file:
                        plaintext_path = Path(plaintext_file.name)
                        os.chmod(plaintext_path, 0o600)
                        if version == bytes((FORMAT_VERSION,)):
                            with blob_path.open("rb") as encrypted_file:
                                plaintext_size = decrypt_file_stream(
                                    old_secret_key,
                                    encrypted_file,
                                    plaintext_file,
                                    file_id=UUID(file_id).bytes,
                                )
                        else:
                            blob = blob_path.read_bytes()
                            plaintext = decrypt_file_bytes(
                                old_secret_key,
                                blob,
                                file_id=(
                                    UUID(file_id).bytes
                                    if version != b"\x01"
                                    else None
                                ),
                            )
                            plaintext_file.write(plaintext)
                            plaintext_size = len(plaintext)
                        if plaintext_size != entry.size:
                            raise DecryptionError(
                                f"Decrypted file size does not match manifest entry {file_id}."
                            )
                        plaintext_file.flush()
                        os.fsync(plaintext_file.fileno())

                    with tempfile.NamedTemporaryFile(
                        mode="wb",
                        dir=self.files_dir,
                        prefix=f".{file_id}.rotate-blob.",
                        suffix=".tmp",
                        delete=False,
                    ) as encrypted_file:
                        staged_path = Path(encrypted_file.name)
                        os.chmod(staged_path, 0o600)
                        with plaintext_path.open("rb") as plaintext_file:
                            encrypt_file_stream(
                                new_public_key,
                                plaintext_file,
                                encrypted_file,
                                entry.size,
                                selected_variant,
                                UUID(file_id).bytes,
                            )
                        encrypted_file.flush()
                        os.fsync(encrypted_file.fileno())

                    new_hash = hashlib.sha256()
                    with staged_path.open("rb") as encrypted_file:
                        while chunk := encrypted_file.read(CHUNK_SIZE):
                            new_hash.update(chunk)
                    staged[file_id] = (
                        staged_path,
                        ManifestEntry(
                            file_id=entry.file_id,
                            original_name=entry.original_name,
                            size=entry.size,
                            created_at=entry.created_at,
                            blob_sha256=new_hash.hexdigest(),
                        ),
                    )
                finally:
                    if plaintext_path is not None and plaintext_path.exists():
                        plaintext_path.unlink()
                    if staged_path is not None and file_id not in staged and staged_path.exists():
                        staged_path.unlink()

            updated_entries = dict(entries)
            for file_id, (_, entry) in staged.items():
                updated_entries[file_id] = entry

            for file_id, (staged_path, _) in staged.items():
                blob_path = self.files_dir / f"{file_id}.qv"
                backup_path = self.files_dir / f".{file_id}.rotate-backup"
                os.link(blob_path, backup_path)
                backups[file_id] = backup_path
                os.replace(staged_path, blob_path)
                installed.append(file_id)

            manifest_existed = self.manifest_path.exists()
            signature_path = manifest_signature_path(self.manifest_path)
            signature_existed = signature_path.exists()
            if manifest_existed:
                manifest_backup = self.root / f".{self.manifest_path.name}.{uuid4().hex}.bak"
                os.link(self.manifest_path, manifest_backup)
            if signature_existed:
                signature_backup = self.root / f".{signature_path.name}.{uuid4().hex}.bak"
                os.link(signature_path, signature_backup)
            manifest_update_started = True
            self._save_entries(updated_entries)
        except BaseException as exc:
            rollback_errors: list[Exception] = []
            for file_id in reversed(installed):
                try:
                    os.replace(backups[file_id], self.files_dir / f"{file_id}.qv")
                except OSError as rollback_error:
                    rollback_errors.append(rollback_error)
                    preserve_backups.add(file_id)
            if manifest_update_started:
                if manifest_backup is not None:
                    try:
                        os.replace(manifest_backup, self.manifest_path)
                        manifest_backup = None
                    except OSError as rollback_error:
                        rollback_errors.append(rollback_error)
                        preserve_manifest_backup = True
                elif not manifest_existed and self.manifest_path.exists():
                    try:
                        self.manifest_path.unlink()
                    except OSError as rollback_error:
                        rollback_errors.append(rollback_error)
                if signature_backup is not None:
                    try:
                        os.replace(signature_backup, signature_path)
                        signature_backup = None
                    except OSError as rollback_error:
                        rollback_errors.append(rollback_error)
                        preserve_signature_backup = True
                elif not signature_existed and signature_path.exists():
                    try:
                        signature_path.unlink()
                    except OSError as rollback_error:
                        rollback_errors.append(rollback_error)
            if rollback_errors:
                raise RuntimeError(
                    "Key rotation failed and rollback was incomplete; preserve the rotation "
                    "backup files before attempting recovery."
                ) from exc
            raise
        finally:
            for staged_path, _ in staged.values():
                if staged_path.exists():
                    staged_path.unlink()
            for file_id, backup_path in backups.items():
                if file_id not in preserve_backups and backup_path.exists():
                    backup_path.unlink()
            if (
                manifest_backup is not None
                and not preserve_manifest_backup
                and manifest_backup.exists()
            ):
                manifest_backup.unlink()
            if (
                signature_backup is not None
                and not preserve_signature_backup
                and signature_backup.exists()
            ):
                signature_backup.unlink()

        return [updated_entries[file_id] for file_id in entries]

    def verify_vault(self, manifest_public_key: bytes) -> VaultVerificationReport:
        """Check the manifest signature and every referenced vault blob hash."""
        entries = load_manifest(self.manifest_path)
        try:
            signature_valid = verify_manifest_signature(
                self.manifest_path,
                manifest_public_key,
                entries,
            )
        except InvalidKeyError:
            signature_valid = False
        invalid_blobs: list[str] = []
        expected_names = {f"{file_id}.qv" for file_id in entries}

        for file_id, entry in entries.items():
            blob_path = self.files_dir / f"{file_id}.qv"
            digest = hashlib.sha256()
            try:
                with blob_path.open("rb") as encrypted_file:
                    while chunk := encrypted_file.read(CHUNK_SIZE):
                        digest.update(chunk)
            except OSError:
                invalid_blobs.append(file_id)
                continue
            if not hmac.compare_digest(digest.hexdigest(), entry.blob_sha256):
                invalid_blobs.append(file_id)

        try:
            for blob_path in self.files_dir.iterdir():
                if blob_path.name.endswith(".qv") and blob_path.name not in expected_names:
                    invalid_blobs.append(f"untracked:{blob_path.name}")
        except OSError:
            invalid_blobs.append("files-directory-unreadable")

        return VaultVerificationReport(
            manifest_signature_valid=signature_valid,
            checked_blobs=len(entries),
            invalid_blobs=tuple(sorted(invalid_blobs)),
        )
