"""Command-line interface for the local QuantumVault prototype."""

from __future__ import annotations

import argparse
import getpass
import os
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from crypto import (
    MLKEM,
    FileVault,
)
from crypto.errors import CryptoError, KeystoreError
from crypto.keystore import change_password, load_private_key, save_private_key
from crypto.sig import ALL_VARIANTS, DEFAULT_VARIANT, MLDSA


def _password(prompt: str) -> str:
    password = getpass.getpass(prompt)
    if not password:
        raise ValueError("Password must not be empty.")
    return password


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="quantumvault")
    subparsers = parser.add_subparsers(dest="command", required=True)

    init = subparsers.add_parser("init", help="initialize a vault directory")
    init.add_argument("vault", help="vault directory")

    keygen = subparsers.add_parser("keygen", help="generate an ML-KEM keypair")
    keygen.add_argument("--variant", default="ML-KEM-768", choices=("ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"))
    keygen.add_argument("--public-key", required=True)
    keygen.add_argument("--secret-key", required=True)

    sig_keygen = subparsers.add_parser(
        "sig-keygen",
        help="generate an ML-DSA manifest-signing keypair",
    )
    sig_keygen.add_argument(
        "--variant",
        default=DEFAULT_VARIANT,
        choices=ALL_VARIANTS,
    )
    sig_keygen.add_argument("--public-key", required=True)
    sig_keygen.add_argument("--secret-key", required=True)

    add = subparsers.add_parser("add", help="encrypt and add a file")
    add.add_argument("vault")
    add.add_argument("source")
    add.add_argument("--public-key", required=True)
    add.add_argument("--manifest-secret-key", required=True)
    add.add_argument(
        "--signature-variant",
        default=DEFAULT_VARIANT,
        choices=ALL_VARIANTS,
    )

    subparsers.add_parser("list", help="list vault files").add_argument("vault")

    get = subparsers.add_parser("get", help="decrypt and restore a file")
    get.add_argument("vault")
    get.add_argument("file_id")
    get.add_argument("--secret-key", required=True)
    get.add_argument("--destination")

    delete = subparsers.add_parser("delete", help="delete a vault file")
    delete.add_argument("vault")
    delete.add_argument("file_id")
    delete.add_argument("--manifest-secret-key", required=True)
    delete.add_argument(
        "--signature-variant",
        default=DEFAULT_VARIANT,
        choices=ALL_VARIANTS,
    )

    verify = subparsers.add_parser(
        "verify-vault",
        help="verify the manifest signature and all blob hashes",
    )
    verify.add_argument("vault")
    verify.add_argument("--manifest-public-key", required=True)

    sign_manifest = subparsers.add_parser(
        "sign-manifest",
        help="sign the current manifest or migrate an unsigned vault",
    )
    sign_manifest.add_argument("vault")
    sign_manifest.add_argument("--manifest-secret-key", required=True)
    sign_manifest.add_argument(
        "--signature-variant",
        default=DEFAULT_VARIANT,
        choices=ALL_VARIANTS,
    )

    change = subparsers.add_parser("change-password", help="change a private-key password")
    change.add_argument("secret_key")

    rotate = subparsers.add_parser("rotate-keys", help="re-wrap vault files with a new ML-KEM keypair")
    rotate.add_argument("vault")
    rotate.add_argument("--secret-key", required=True, help="current password-protected private key")
    rotate.add_argument("--new-public-key", required=True, help="output path for the new public key")
    rotate.add_argument("--new-secret-key", required=True, help="output path for the new password-protected private key")
    rotate.add_argument("--variant", default="ML-KEM-768", choices=("ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"))
    rotate.add_argument("--manifest-secret-key", required=True)
    rotate.add_argument(
        "--signature-variant",
        default=DEFAULT_VARIANT,
        choices=ALL_VARIANTS,
    )

    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        if args.command == "init":
            root = Path(args.vault)
            (root / "files").mkdir(parents=True, exist_ok=True)
            (root / "restored").mkdir(parents=True, exist_ok=True)
            print(root)
            return 0

        if args.command == "keygen":
            public_key, secret_key = MLKEM(args.variant).generate_keypair()
            public_path = Path(args.public_key)
            public_path.parent.mkdir(parents=True, exist_ok=True)
            public_path.write_bytes(public_key)
            os.chmod(public_path, 0o644)
            password = _password("New private-key password: ")
            confirmation = _password("Confirm private-key password: ")
            if password != confirmation:
                raise ValueError("Passwords do not match.")
            save_private_key(args.secret_key, secret_key, password)
            print(public_path)
            print(args.secret_key)
            return 0

        if args.command == "sig-keygen":
            public_key, secret_key = MLDSA(args.variant).generate_keypair()
            public_path = Path(args.public_key)
            public_path.parent.mkdir(parents=True, exist_ok=True)
            public_path.write_bytes(public_key)
            os.chmod(public_path, 0o644)
            password = _password("New manifest-signing key password: ")
            confirmation = _password("Confirm manifest-signing key password: ")
            if password != confirmation:
                raise ValueError("Passwords do not match.")
            save_private_key(args.secret_key, secret_key, password)
            print(public_path)
            print(args.secret_key)
            return 0

        if args.command == "add":
            public_key = Path(args.public_key).read_bytes()
            signing_password = _password("Manifest signing-key password: ")
            signing_key = load_private_key(args.manifest_secret_key, signing_password)
            vault = FileVault(
                args.vault,
                signing_key,
                args.signature_variant,
            )
            entry = vault.add(args.source, public_key)
            print(entry.file_id)
            return 0

        if args.command == "list":
            entries = FileVault(args.vault).list()
            if not entries:
                print("No files.")
                return 0
            for entry in entries:
                print(f"{entry.file_id}\t{entry.original_name}\t{entry.size}")
            return 0

        if args.command == "get":
            password = _password("Private-key password: ")
            secret_key = load_private_key(args.secret_key, password)
            restored = FileVault(args.vault).get(
                args.file_id,
                secret_key,
                args.destination,
            )
            print(restored)
            return 0

        if args.command == "delete":
            signing_password = _password("Manifest signing-key password: ")
            signing_key = load_private_key(args.manifest_secret_key, signing_password)
            entry = FileVault(
                args.vault,
                signing_key,
                args.signature_variant,
            ).delete(args.file_id)
            print(entry.file_id)
            return 0

        if args.command == "verify-vault":
            public_key = Path(args.manifest_public_key).read_bytes()
            report = FileVault(args.vault).verify_vault(public_key)
            print(
                "Manifest signature: "
                + ("valid" if report.manifest_signature_valid else "INVALID")
            )
            print(f"Checked {report.checked_blobs} blob(s).")
            for blob_id in report.invalid_blobs:
                print(f"Invalid blob: {blob_id}", file=sys.stderr)
            return 0 if report.valid else 1

        if args.command == "sign-manifest":
            signing_password = _password("Manifest signing-key password: ")
            signing_key = load_private_key(args.manifest_secret_key, signing_password)
            FileVault(
                args.vault,
                signing_key,
                args.signature_variant,
            ).sign_manifest()
            print(f"Signed {Path(args.vault) / 'manifest.json'}")
            return 0

        if args.command == "change-password":
            old_password = _password("Current private-key password: ")
            new_password = _password("New private-key password: ")
            confirmation = _password("Confirm private-key password: ")
            if new_password != confirmation:
                raise ValueError("Passwords do not match.")
            change_password(args.secret_key, old_password, new_password)
            print(args.secret_key)
            return 0

        if args.command == "rotate-keys":
            old_key_path = Path(args.secret_key).resolve()
            public_path = Path(args.new_public_key).resolve()
            secret_path = Path(args.new_secret_key).resolve()
            if public_path == secret_path or old_key_path in (public_path, secret_path):
                raise ValueError("New key output paths must be distinct from each other and the current key.")
            if public_path.exists() or secret_path.exists():
                raise FileExistsError("New key output paths must not already exist.")

            old_password = _password("Current private-key password: ")
            old_secret_key = load_private_key(args.secret_key, old_password)
            signing_password = _password("Manifest signing-key password: ")
            signing_key = load_private_key(
                args.manifest_secret_key,
                signing_password,
            )
            new_password = _password("New private-key password: ")
            confirmation = _password("Confirm new private-key password: ")
            if new_password != confirmation:
                raise ValueError("Passwords do not match.")

            new_public_key, new_secret_key = MLKEM(args.variant).generate_keypair()
            save_private_key(str(secret_path), new_secret_key, new_password)
            public_path.parent.mkdir(parents=True, exist_ok=True)
            public_path.write_bytes(new_public_key)
            os.chmod(public_path, 0o644)

            updated = FileVault(
                args.vault,
                signing_key,
                args.signature_variant,
            ).rotate_keys(
                old_secret_key,
                new_public_key,
                args.variant,
            )
            print(f"Rotated {len(updated)} file(s).")
            print(public_path)
            print(secret_path)
            return 0
    except (CryptoError, KeystoreError, ValueError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
