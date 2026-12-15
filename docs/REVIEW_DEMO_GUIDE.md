# QuantumVault - Reviewer Demo Guide

## Project Overview
QuantumVault is a post-quantum secure file storage project using Rust, C, and hybrid cryptography.

## Cryptographic Workflow
1. ML-KEM-768 establishes a shared secret.
2. HKDF-SHA256 derives an AES-256 key.
3. AES-256-GCM encrypts and authenticates file data.
4. The intended recipient can decrypt the encrypted file.

## Build Verification
Run: `cd ~/QuantumVault/filesystem && cargo build --bins`

## C Hybrid Encryption Demo
Run: `./pqc-demo/hybrid_crypto_demo`

## Disk Round-Trip Demo
Run: `./pqc-demo/hybrid_disk_roundtrip`

## Encrypted Filesystem
The FUSE-based filesystem provides a mounted view of files while storing encrypted data in the application storage directory.

## Security Checks
- AES-GCM authentication rejects incorrect keys or modified ciphertext.
- Recipient decryption is checked.
- Encrypted storage should not expose the original plaintext.
- Private keys should not be included in encrypted evidence files.

## Limitations
This project is a prototype and is not a formally certified production cryptographic system.
## FUSE Practical Demonstration

1. Start filesystem: `cd ~/QuantumVault/filesystem && cargo run --bin filesystem`
2. Verify mount: `mountpoint /tmp/quantumvault_mount`
3. Create sample file: `echo "QuantumVault reviewer demo file." > ~/reviewer_demo.txt`
4. Copy file into FUSE: `cp ~/reviewer_demo.txt /tmp/quantumvault_mount/reviewer_demo.txt`
5. Read through FUSE: `cat /tmp/quantumvault_mount/reviewer_demo.txt`
6. Inspect backend: `ls -lh ~/.local/share/quantumvault/files/`

## Practical Validation

- FUSE filesystem startup and mount verified.
- File creation and reading through mounted directory verified.
- Corresponding encrypted `.qv` backend container observed.
- Standalone C hybrid encryption demonstration passed.
- Rust-C FFI tests previously passed.

Note: FUSE file storage and standalone C encryption are separate demonstrations. End-to-end decryption of a FUSE-stored file requires separate validation.

## Week 3: ML-DSA-65 File Signature Demonstration

1. Start the filesystem: `cd ~/QuantumVault/filesystem && cargo run --bin filesystem`
2. Enter the existing QuantumVault passphrase when prompted.
3. Confirm startup reports `Existing ML-DSA-65 signing key found.`
4. Confirm the test file reports `Verified signed file: week3_signature_test.txt` after a restart.
5. Verify the mount: `mountpoint /tmp/quantumvault_mount`
6. Read the signed test file: `cat /tmp/quantumvault_mount/week3_signature_test.txt`
7. Run signature tests: `cd ~/QuantumVault/filesystem && cargo test signature_tests -- --nocapture`
8. Run the complete filesystem tests: `cargo test`
9. Run Rust FFI regression tests: `cd ~/QuantumVault/rust-ffi && cargo test`

Expected signature tests:
- `valid_signed_file_is_verified`
- `modified_content_is_rejected`
- `modified_signature_is_rejected`
- `renamed_signed_file_is_rejected`

All four tests passed during Week 3 validation.

Legacy unsigned files are intentionally supported for backward compatibility. They are readable but are not represented as signature-verified.


## Week 4: Secure Memory and Recipient Tampering Demonstration

Run the recipient-encryption regression tests:

`cd ~/QuantumVault && cargo test --manifest-path rust-ffi/Cargo.toml recipient_encryption::tests:: -- --nocapture`

Expected: 9 passed, 0 failed. In particular, verify:
- `modified_kem_ciphertext_is_rejected`
- `modified_aes_gcm_payload_is_rejected`
- `wrong_recipient_cannot_decrypt`
- `recipient_encryption_roundtrip`

Run the complete Rust FFI suite:

`cargo test --manifest-path rust-ffi/Cargo.toml`

Expected: 56 passed, 0 failed.

Run the complete filesystem suite:

`cargo test --manifest-path filesystem/Cargo.toml`

Expected: 7 passed, 0 failed.

The AES-GCM payload tampering test changes a byte in the encrypted
payload and expects decryption to fail with `AuthenticationFailed`.
All tampering tests use isolated test data; do not modify production
backend files during the demonstration.

Secure-memory implementation uses `mlock`, secure cleansing, and
zeroization. These controls are defense in depth and do not guarantee
that every sensitive memory copy is locked.

Legacy unsigned files remain readable but are not signature-verified.
