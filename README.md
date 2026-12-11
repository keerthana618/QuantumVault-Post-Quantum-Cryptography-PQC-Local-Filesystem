# QuantumVault-Post-Quantum-Cryptography-PQC-Local-Filesystem

QuantumVault is a Python cryptography prototype for a local-filesystem vault. It combines NIST-standardized post-quantum primitives with authenticated symmetric encryption and password-derived key storage.

## Implemented components

- **ML-KEM**: ML-KEM-512, ML-KEM-768, and ML-KEM-1024 key encapsulation through `liboqs`
- **ML-DSA**: ML-DSA-44, ML-DSA-65, and ML-DSA-87 digital signatures through `liboqs`
- **AES-256-GCM**: random-nonced authenticated encryption with optional AAD
- **HKDF-SHA256**: RFC 5869 key derivation for strong input key material
- **Argon2id keystore**: password-protected private-key storage with AES-256-GCM
- **File envelope**: versioned ML-KEM + HKDF-SHA256 + AES-256-GCM blobs, with 1 MiB streaming chunks and unique counter-based nonces
- **Local vault workflow**: streaming add/get operations, UUID-bound blobs, and a SHA-256-backed JSON manifest
- **Error handling**: normalized cryptographic exceptions for invalid keys, unavailable backends, and decryption failures

The cryptographic modules are in `crypto/`. Unit tests are in `tests/`, and native backend round-trip checks are in `scripts/`.

The `FileVault` API adds a file to a vault directory and restores it by ID:

```python
from crypto import FileVault, MLKEM
from crypto.sig import MLDSA

public_key, secret_key = MLKEM("ML-KEM-768").generate_keypair()
signing_public_key, signing_secret_key = MLDSA("ML-DSA-65").generate_keypair()
vault = FileVault("./my-vault", signing_secret_key)
entry = vault.add("./report.pdf", public_key)
restored_path = vault.get(entry.file_id, secret_key)
report = FileVault("./my-vault").verify_vault(signing_public_key)
```

New blobs use version 3, which authenticates each 1 MiB chunk independently,
with a per-file nonce prefix and increasing chunk counter. Version 1 and
version 2 blobs remain decryptable. See
[`docs/DESIGN.md`](docs/DESIGN.md) for the format layout and manifest behavior.
Vault mutations require an ML-DSA manifest-signing key. The detached signature
is stored as `manifest.json.sig`; verification requires the trusted public key.

## Requirements

- Python 3.10 or newer
- `liboqs` shared library enabled for ML-KEM and ML-DSA
- Windows, Linux, or macOS capable of running the native `liboqs` backend

Python dependencies are listed in `requirements.txt`:

```text
liboqs-python==0.16.0.2
pytest>=8.0
cryptography>=46.0
argon2-cffi>=25.1
```

## Setup

Create and activate a virtual environment.

Linux or macOS:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

Windows PowerShell:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

The `liboqs-python` package requires a compatible native `liboqs` runtime. If a system package or shared library is unavailable, build `liboqs` with the ML-KEM and ML-DSA algorithms you need, then expose the shared-library directory to the process through `LD_LIBRARY_PATH`, `DYLD_LIBRARY_PATH`, or `LIBOQS_LIBRARY` and `PATH` as appropriate for the platform.

The repository includes `scripts/build_liboqs.sh` for Linux-style environments.

## Verification

Run the unit test suite:

```bash
python -m pytest -q
```

Run native ML-KEM checks:

```bash
python scripts/check_liboqs_kem.py
python scripts/check_kem_roundtrip.py
```

Run native ML-DSA checks:

```bash
python scripts/check_sig_roundtrip.py
```

## CLI

The local CLI supports initialization, ML-KEM and ML-DSA key generation,
add/list/get/delete, vault verification, and private-key password changes:

```bash
python scripts/quantumvault.py init ./my-vault
python scripts/quantumvault.py keygen --variant ML-KEM-768 \
  --public-key ./public.key --secret-key ./secret.key
python scripts/quantumvault.py sig-keygen --variant ML-DSA-65 \
  --public-key ./manifest-signing.pub --secret-key ./manifest-signing.key
python scripts/quantumvault.py add ./my-vault ./report.pdf \
  --public-key ./public.key --manifest-secret-key ./manifest-signing.key
python scripts/quantumvault.py list ./my-vault
python scripts/quantumvault.py get ./my-vault <file-id> --secret-key ./secret.key
python scripts/quantumvault.py verify-vault ./my-vault \
  --manifest-public-key ./manifest-signing.pub
python scripts/quantumvault.py sign-manifest ./my-vault \
  --manifest-secret-key ./manifest-signing.key
python scripts/quantumvault.py delete ./my-vault <file-id> \
  --manifest-secret-key ./manifest-signing.key
python scripts/quantumvault.py change-password ./secret.key
python scripts/quantumvault.py rotate-keys ./my-vault \
  --secret-key ./secret.key --new-public-key ./public-v2.key \
  --new-secret-key ./secret-v2.key --variant ML-KEM-768 \
  --manifest-secret-key ./manifest-signing.key
```

Key rotation writes the replacement keypair to new paths and re-wraps every
vault file before completing. Keep the existing private key until rotation
finishes and verify the new key can restore files before retiring the old one.
Keep the manifest-signing secret key separate from the vault; `verify-vault`
reports signature validity and all missing, modified, or untracked blobs.
Use `sign-manifest` to sign an existing unsigned manifest without changing its
entries or blobs.

Use `python -c "import oqs; print(oqs.get_enabled_kem_mechanisms())"` to inspect available ML-KEM mechanisms and `python -c "import oqs; print(oqs.get_enabled_sig_mechanisms())"` to inspect available ML-DSA mechanisms.

## Project status

The ML-KEM, ML-DSA, AES-GCM, HKDF-SHA256, password-protected keystore, and file-envelope layers have working implementations and tests. ML-KEM and ML-DSA round-trip checks pass against the native standardized mechanisms in the configured liboqs build.

This repository is a cryptographic component prototype, not yet a complete production vault application. It includes local vault operations, a CLI, password-protected keys, and key rotation; backup and recovery and hardened end-to-end integration remain out of scope.
