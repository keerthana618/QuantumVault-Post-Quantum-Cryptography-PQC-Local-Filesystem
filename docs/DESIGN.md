# QuantumVault file format and local workflow

## Encrypted blob

New blobs use format version 3 and are encrypted in 1 MiB chunks:

| Field | Size |
| --- | ---: |
| Format version | 1 byte |
| Random file ID | 16 bytes |
| ML-KEM ciphertext | 768, 1088, or 1568 bytes |
| Plaintext size | 8 bytes |
| Per-file nonce prefix | 4 bytes |
| Repeated chunk records | Counter (8 bytes), ciphertext, and 16-byte tag |

ML-KEM encapsulates a shared secret for the recipient. HKDF-SHA256 derives an
AES-256 key from that secret and the file ID and nonce prefix. Every chunk's
12-byte AES-GCM nonce is its file's random 4-byte prefix followed by its
8-byte monotonically increasing counter. Thus, counters make nonces unique
within a file without retaining file contents in memory. The format version,
file ID, KEM ciphertext, size, nonce prefix, and chunk counter are authenticated
as associated data. The declared size determines how many chunks must exist,
so truncation, reordering, counter edits, and trailing data are rejected.
Decryption writes to a temporary file and publishes it only after every chunk
authenticates.

Version 2 blobs use a single nonce and remain decryptable, as do legacy version
1 blobs, which did not contain a file ID. New writes always use version 3.

## Vault directory

`FileVault(root).add(source, public_key)` streams an encrypted blob to
`root/files/<file-id>.qv` and records its UUID, original basename, plaintext
size, UTC creation time, and SHA-256 blob digest in `root/manifest.json`.
`FileVault(root).get(file_id, secret_key)` verifies the blob digest and streams
authenticated plaintext to `root/restored/<basename>`.
Both the manifest and written files are restricted to owner-only permissions
where supported by the host operating system.

`FileVault(root).rotate_keys(old_secret_key, new_public_key)` first stages and
verifies replacement blobs for every manifest entry, preserving file IDs and
metadata while updating each blob digest. Only after all replacements have
been prepared are the encrypted blobs and manifest switched to the new key.
If installation fails, backups are used to restore already replaced blobs and
the previous manifest.
The CLI stores the new private key at a separate path so the existing key is
available until rotation succeeds.

The manifest is not encrypted: filenames, sizes, timestamps, IDs, and blob
hashes are visible to anyone who can read it. The SHA-256 digest detects
accidental or uncoordinated blob changes; AES-GCM remains the authenticity
check for the encrypted contents. This prototype does not provide atomic
transactions spanning the blob and manifest files.
