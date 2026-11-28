# QuantumVault file format and local workflow

## Encrypted blob

New blobs use format version 2:

| Field | Size |
| --- | ---: |
| Format version | 1 byte |
| Random file ID | 16 bytes |
| ML-KEM ciphertext | 768, 1088, or 1568 bytes |
| AES-GCM nonce | 12 bytes |
| Ciphertext and authentication tag | variable, including a 16-byte tag |

ML-KEM encapsulates a shared secret for the recipient. HKDF-SHA256 derives an
AES-256 key from that secret using the nonce as salt. AES-256-GCM encrypts the
file contents. The version, file ID, and ML-KEM ciphertext are authenticated
as associated data, so changing the file ID or KEM ciphertext invalidates
authentication. The file ID is a random UUID generated when a file is added.

Version 1 blobs did not contain a file ID and authenticated only the version
and KEM ciphertext. They remain readable for compatibility; new writes always
use version 2.

## Vault directory

`FileVault(root).add(source, public_key)` writes an encrypted blob to
`root/files/<file-id>.qv` and records its UUID, original basename, plaintext
size, UTC creation time, and SHA-256 blob digest in `root/manifest.json`.
`FileVault(root).get(file_id, secret_key)` verifies the blob digest and
authenticated file ID before writing plaintext to `root/restored/<basename>`.
Both the manifest and written files are restricted to owner-only permissions
where supported by the host operating system.

The manifest is not encrypted: filenames, sizes, timestamps, IDs, and blob
hashes are visible to anyone who can read it. The SHA-256 digest detects
accidental or uncoordinated blob changes; AES-GCM remains the authenticity
check for the encrypted contents. This prototype does not provide atomic
transactions spanning the blob and manifest files.
