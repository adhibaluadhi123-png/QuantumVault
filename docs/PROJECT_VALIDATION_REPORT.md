# QuantumVault - Project Validation Report

## 1. Project Overview

QuantumVault is a post-quantum encrypted filesystem project using ML-KEM-768 and AES-256-GCM, with a Rust-based FUSE filesystem and C cryptographic integration.

## 2. Verified Components

### C Hybrid Encryption
- ML-KEM-768 keypair generation tested.
- Shared secret agreement tested.
- HKDF-SHA256 key derivation tested.
- AES-256-GCM encryption and decryption tested.
- Wrong AES key rejection tested.
- Recipient decryption and content matching tested.

### Disk Round-Trip
- Encrypted container written to disk.
- Container reopened and ciphertext read from disk.
- Recipient decryption tested.
- Wrong-key rejection after disk read tested.
- Original and recovered data matched.

### Rust FFI and Key Management
- Rust FFI project build verified.
- Passphrase-protected key storage implementation present.
- Authentication failure handling implemented.

## 3. FUSE Filesystem Status

- Rust FUSE filesystem builds and mounts successfully.
- Existing ML-KEM-768 key unlock verified using the existing passphrase.
- Protected ML-DSA-65 signing key creation and subsequent unlock verified.
- Nine pre-existing legacy unsigned files loaded without migration or modification.
- New file creation, writing, and reading through the live FUSE mount verified.
- New signed file persisted in encrypted backend storage.
- Backend container magic observed as QVAULT02.
- Plaintext search in the tested backend file returned no match.
- After unmount and restart, the new file's ML-DSA-65 signature was successfully verified.
- Legacy unsigned files remain readable but are explicitly reported as not signature-verified.

## 4. Test Evidence

C Hybrid Encryption Demo:
- C HYBRID ENCRYPTION DEMO PASSED.

Disk Round-Trip Test:
- DISK ROUND-TRIP TEST PASSED.

ML-DSA-65 Signature Tests:
- Valid signed-file verification passed.
- Modified content rejected.
- Modified signature rejected.
- Renamed signed file rejected.
- All 4 filesystem signature tests passed.
- Full filesystem suite: 7 passed, 0 failed.
- Full Rust FFI suite: 53 passed, 0 failed.

## 5. Week 3 Signature Validation

- ML-DSA-65 signing and verification integrated into the FUSE filesystem.
- Signed-file envelope binds the filename and file content to the signature.
- New files are signed when created and updated.
- Signatures are verified when signed files are loaded and before file content is read.
- Modified content rejection tested.
- Modified signature rejection tested.
- Renamed signed-file rejection tested.
- Valid signed-file verification tested.
- ML-DSA-65 private key is stored in a passphrase-protected key container.

### Test Results

- Rust FFI: 53 tests passed, 0 failed.
- Filesystem: 7 tests passed, 0 failed.
- Total across both crates: 60 tests passed, 0 failed.

## 6. Remaining Work and Validation Notes

- Final source-code and repository review.
- Final review demonstration and presentation preparation.
- Legacy unsigned files have not been migrated; they remain readable but are not covered by ML-DSA signature verification.
- Tampering tests are isolated unit tests; no production encrypted backend files were deliberately corrupted.
- QuantumVault remains a prototype and has not undergone formal certification or an independent security audit.


## 7. Week 4: Secure Memory and Tampering Regression Validation

- Added a recipient-encryption test that modifies the AES-GCM payload and
  confirms that decryption returns `AuthenticationFailed`.
- Existing ML-KEM ciphertext tampering test also passes.
- Recipient-encryption tests: 9 passed, 0 failed.
- Full Rust FFI suite: 56 passed, 0 failed.
- Full filesystem suite: 7 passed, 0 failed.
- Combined latest regression result: 63 passed, 0 failed.
- Secret buffers use `mlock` and secure cleansing; FUSE passphrases
  are handled by a locked, zeroizing wrapper.
- The unused duplicate `filesystem/pqc-engine/` directory was moved to
  `/tmp/quantumvault-pqc-engine-backup`; the active engine remains in `rust-ffi/`.
- Validation used isolated test data. Production encrypted backend files
  and existing keys were not deliberately modified.

Legacy unsigned files remain readable for backward compatibility but
are not covered by ML-DSA signature verification. Automatic migration
has not been implemented.

Memory locking is defense in depth, not a guarantee that every sensitive
memory copy is locked. QuantumVault remains a prototype and has not
undergone formal certification or an independent security audit.
