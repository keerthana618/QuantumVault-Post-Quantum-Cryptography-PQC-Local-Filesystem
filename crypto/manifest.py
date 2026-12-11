"""JSON manifest for encrypted files stored by :mod:`crypto.vault`."""

from __future__ import annotations

import base64
import binascii
import json
import os
import re
import tempfile
from dataclasses import asdict, dataclass
from pathlib import Path
from uuid import UUID

from .sig import ALL_VARIANTS, DEFAULT_VARIANT, MLDSA

MANIFEST_VERSION = 1
MANIFEST_SIGNATURE_VERSION = 1
MANIFEST_SIGNATURE_CONTEXT = b"quantumvault-manifest-v1"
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


def _manifest_document(entries: dict[str, ManifestEntry]) -> dict:
    for file_id, entry in entries.items():
        if not isinstance(entry, ManifestEntry) or file_id != entry.file_id:
            raise ManifestError("Manifest keys must match their ManifestEntry IDs.")
    return {
        "version": MANIFEST_VERSION,
        "files": {file_id: asdict(entry) for file_id, entry in sorted(entries.items())},
    }


def _canonical_manifest(document: dict) -> bytes:
    return json.dumps(
        document,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def manifest_signature_path(path: str | os.PathLike) -> Path:
    manifest_path = Path(path)
    return manifest_path.with_name(f"{manifest_path.name}.sig")


def _write_temporary(path: Path, contents: bytes) -> str:
    with tempfile.NamedTemporaryFile(
        mode="wb",
        dir=path.parent,
        prefix=f".{path.name}.",
        suffix=".tmp",
        delete=False,
    ) as temporary:
        os.chmod(temporary.name, 0o600)
        temporary.write(contents)
        temporary.flush()
        os.fsync(temporary.fileno())
        return temporary.name


def _restore_file(path: Path, contents: bytes | None) -> None:
    if contents is None:
        if path.exists():
            path.unlink()
        return
    temp_path = _write_temporary(path, contents)
    try:
        os.replace(temp_path, path)
    finally:
        if os.path.exists(temp_path):
            os.unlink(temp_path)
    os.chmod(path, 0o600)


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
        or isinstance(document.get("version"), bool)
        or not isinstance(document.get("version"), int)
        or document.get("version") != MANIFEST_VERSION
        or not isinstance(document.get("files"), dict)
        or set(document) != {"version", "files"}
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
    manifest_path = Path(path)
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    document = _manifest_document(entries)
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


def save_signed_manifest(
    path: str | os.PathLike,
    entries: dict[str, ManifestEntry],
    secret_key: bytes,
    variant: str = DEFAULT_VARIANT,
) -> None:
    """Atomically persist a manifest and its detached ML-DSA signature."""
    manifest_path = Path(path)
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    signature_path = manifest_signature_path(manifest_path)
    document = _manifest_document(entries)
    canonical = _canonical_manifest(document)
    signature = MLDSA(variant).sign(
        secret_key,
        canonical,
        context=MANIFEST_SIGNATURE_CONTEXT,
    )
    signature_document = {
        "version": MANIFEST_SIGNATURE_VERSION,
        "variant": variant,
        "signature": base64.b64encode(signature).decode("ascii"),
    }
    manifest_contents = (json.dumps(document, indent=2, sort_keys=True) + "\n").encode("utf-8")
    signature_contents = (
        json.dumps(signature_document, indent=2, sort_keys=True) + "\n"
    ).encode("utf-8")

    previous_manifest = manifest_path.read_bytes() if manifest_path.exists() else None
    previous_signature = signature_path.read_bytes() if signature_path.exists() else None
    manifest_temp: str | None = None
    signature_temp: str | None = None
    manifest_replaced = False
    signature_replaced = False
    try:
        manifest_temp = _write_temporary(manifest_path, manifest_contents)
        signature_temp = _write_temporary(signature_path, signature_contents)
        os.replace(manifest_temp, manifest_path)
        manifest_temp = None
        manifest_replaced = True
        os.replace(signature_temp, signature_path)
        signature_temp = None
        signature_replaced = True
        os.chmod(manifest_path, 0o600)
        os.chmod(signature_path, 0o600)
    except BaseException as exc:
        rollback_errors: list[OSError] = []
        if signature_replaced:
            try:
                _restore_file(signature_path, previous_signature)
            except OSError as rollback_error:
                rollback_errors.append(rollback_error)
        if manifest_replaced:
            try:
                _restore_file(manifest_path, previous_manifest)
            except OSError as rollback_error:
                rollback_errors.append(rollback_error)
        if rollback_errors:
            raise RuntimeError(
                "Manifest update failed and rollback was incomplete."
            ) from exc
        raise
    finally:
        for temp_path in (manifest_temp, signature_temp):
            if temp_path is not None and os.path.exists(temp_path):
                os.unlink(temp_path)


def verify_manifest_signature(
    path: str | os.PathLike,
    public_key: bytes,
    entries: dict[str, ManifestEntry] | None = None,
) -> bool:
    """Verify the detached signature against the canonical manifest contents."""
    manifest_path = Path(path)
    signature_path = manifest_signature_path(manifest_path)
    try:
        if not manifest_path.is_file():
            return False
        signature_document = json.loads(signature_path.read_text(encoding="utf-8"))
        if (
            not isinstance(signature_document, dict)
            or set(signature_document) != {"version", "variant", "signature"}
            or isinstance(signature_document["version"], bool)
            or not isinstance(signature_document["version"], int)
            or signature_document["version"] != MANIFEST_SIGNATURE_VERSION
            or not isinstance(signature_document["variant"], str)
            or signature_document["variant"] not in ALL_VARIANTS
            or not isinstance(signature_document["signature"], str)
        ):
            return False
        signature = base64.b64decode(signature_document["signature"], validate=True)
        if entries is None:
            entries = load_manifest(manifest_path)
    except FileNotFoundError:
        return False
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, binascii.Error, ValueError):
        return False

    document = _manifest_document(entries)
    return MLDSA(signature_document["variant"]).verify(
        public_key,
        _canonical_manifest(document),
        signature,
        context=MANIFEST_SIGNATURE_CONTEXT,
    )
