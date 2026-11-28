"""JSON manifest for encrypted files stored by :mod:`crypto.vault`."""

from __future__ import annotations

import json
import os
import re
import tempfile
from dataclasses import asdict, dataclass
from pathlib import Path
from uuid import UUID


MANIFEST_VERSION = 1
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


class ManifestError(ValueError):
    """Raised when a vault manifest is malformed or inconsistent."""


@dataclass(frozen=True)
class ManifestEntry:
    file_id: str
    original_name: str
    size: int
    created_at: str
    blob_sha256: str

    def __post_init__(self) -> None:
        if not isinstance(self.file_id, str):
            raise ManifestError("Manifest file ID must be a UUID.")
        try:
            normalized_id = str(UUID(self.file_id))
        except (ValueError, AttributeError) as exc:
            raise ManifestError("Manifest file ID must be a UUID.") from exc
        if normalized_id != self.file_id:
            raise ManifestError("Manifest file ID must use canonical UUID format.")
        if (
            not isinstance(self.original_name, str)
            or not self.original_name
            or self.original_name in {".", ".."}
            or "/" in self.original_name
            or "\\" in self.original_name
        ):
            raise ManifestError("Manifest original name must be a plain file name.")
        if isinstance(self.size, bool) or not isinstance(self.size, int) or self.size < 0:
            raise ManifestError("Manifest file size must be a non-negative integer.")
        if not isinstance(self.created_at, str) or not self.created_at:
            raise ManifestError("Manifest creation time must be a non-empty string.")
        if not isinstance(self.blob_sha256, str) or not _SHA256_RE.fullmatch(self.blob_sha256):
            raise ManifestError("Manifest blob hash must be a lowercase SHA-256 digest.")


def load_manifest(path: str | os.PathLike) -> dict[str, ManifestEntry]:
    """Load entries; a missing manifest represents an empty vault."""
    manifest_path = Path(path)
    try:
        document = json.loads(manifest_path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ManifestError(f"Could not read manifest {manifest_path}: {exc}") from exc

    if (
        not isinstance(document, dict)
        or document.get("version") != MANIFEST_VERSION
        or not isinstance(document.get("files"), dict)
    ):
        raise ManifestError("Manifest has an unsupported or malformed structure.")

    entries: dict[str, ManifestEntry] = {}
    for file_id, raw_entry in document["files"].items():
        if not isinstance(file_id, str) or not isinstance(raw_entry, dict):
            raise ManifestError("Manifest file entries must be objects keyed by UUID.")
        try:
            entry = ManifestEntry(**raw_entry)
        except TypeError as exc:
            raise ManifestError(f"Manifest entry {file_id!r} has invalid fields.") from exc
        if entry.file_id != file_id:
            raise ManifestError(f"Manifest key does not match file ID {file_id!r}.")
        entries[file_id] = entry
    return entries


def save_manifest(path: str | os.PathLike, entries: dict[str, ManifestEntry]) -> None:
    """Atomically persist validated entries with owner-only permissions."""
    for file_id, entry in entries.items():
        if not isinstance(entry, ManifestEntry) or file_id != entry.file_id:
            raise ManifestError("Manifest keys must match their ManifestEntry IDs.")

    manifest_path = Path(path)
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    document = {
        "version": MANIFEST_VERSION,
        "files": {file_id: asdict(entry) for file_id, entry in sorted(entries.items())},
    }
    temp_path: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=manifest_path.parent,
            prefix=f".{manifest_path.name}.",
            suffix=".tmp",
            delete=False,
        ) as temporary:
            temp_path = temporary.name
            os.chmod(temp_path, 0o600)
            json.dump(document, temporary, indent=2, sort_keys=True)
            temporary.write("\n")
            temporary.flush()
            os.fsync(temporary.fileno())
        os.replace(temp_path, manifest_path)
        os.chmod(manifest_path, 0o600)
    finally:
        if temp_path is not None and os.path.exists(temp_path):
            os.unlink(temp_path)
