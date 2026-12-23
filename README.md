# QuantumVault

## Overview
QuantumVault is a post-quantum cryptography-based secure file storage project designed to protect files using modern cryptographic techniques.

## Key Features
- **ML-KEM-768:** Post-quantum key encapsulation for secure key exchange.
- **Hybrid Encryption:** HKDF-SHA256 and AES-256-GCM for secure file encryption.
- **ML-DSA-65:** Post-quantum digital signatures for file authenticity and integrity verification.
- **Rust-C FFI Integration:** Connects Rust filesystem functionality with cryptographic operations implemented through C.
- **Secure Memory Management:** Uses memory locking and secure memory cleanup techniques to reduce exposure of sensitive data.
- **Encrypted File Storage:** Stores encrypted files through the QuantumVault filesystem.
- **Tampering Detection:** Detects unauthorized modifications to encrypted payloads and signed files.

## Technology Stack
- Rust
- C
- Open Quantum Safe (liboqs)
- ML-KEM-768
- ML-DSA-65
- AES-256-GCM
- HKDF-SHA256
- FUSE

## Project Structure
- `rust-ffi/` – Rust-C cryptographic integration.
- `filesystem/` – Encrypted filesystem implementation.
- `pqc-demo/` – Post-quantum cryptography demonstrations.
- `dashboard/` – QuantumVault security dashboard.
- `docs/` – Project validation and demo documentation.
- `reports/` – Security audit and project review reports.

## Project Status
Core encryption, digital signature verification, secure memory handling, and encrypted file storage components have been implemented and tested.

## Security
QuantumVault uses authenticated encryption and post-quantum cryptographic algorithms to strengthen file confidentiality, integrity, and authenticity.

## Contributors
QuantumVault Development Team

## Week 3 Progress
- Integrated ML-DSA-65 digital signatures for file authenticity.
- Implemented signature verification and tampering detection.
- Validated signed-file integrity through security tests.
