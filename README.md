# QuantumVault

**QuantumVault** is a secure, encrypted virtual filesystem built using Rust, C, FUSE, and post-quantum cryptography.

It provides a virtual filesystem in which files are encrypted before being stored in the underlying vault directory. Users can initialize a vault, unlock and mount it, perform file operations through the mounted filesystem, and unmount it when finished.

## Features

- **Post-Quantum Key Encapsulation:** Uses ML-KEM-768 through the Open Quantum Safe (liboqs) library.
- **Authenticated Encryption:** Uses AES-256-GCM to encrypt and authenticate file contents.
- **Key Derivation:** Uses HKDF-SHA256 for deriving encryption keys and Argon2id for master-password-based key derivation.
- **Secure Memory:** Implements C-based secure memory allocation using memory locking and explicit memory cleansing.
- **Rust-C Integration:** Integrates the cryptographic engine and secure-memory functions through Rust FFI.
- **Encrypted File Storage:** Stores encrypted file contents separately from their metadata.
- **File Metadata Management:** Maintains file permissions and timestamps.
- **Transactional File Operations:** Uses transaction journals and recovery mechanisms for file creation, replacement, and deletion.
- **Password Protection:** Prompts users for their master password without displaying it in the terminal.

## Technology Stack

| Component | Technology |
|---|---|
| Main implementation | Rust |
| Low-level cryptography | C |
| Filesystem interface | FUSE |
| Post-quantum algorithm | ML-KEM-768 |
| Symmetric encryption | AES-256-GCM |
| Key derivation | Argon2id, HKDF-SHA256 |
| Cryptographic library | Open Quantum Safe (liboqs) |
| Serialization | Serde, Bincode |
| Secure memory | C, mmap, mlock |
| Rust-C integration | FFI |

## Project Structure

```text
QuantumVault/
│
├── filesystem/
│   ├── c-engine/
│   │   ├── crypto.c
│   │   ├── crypto.h
│   │   ├── secure_memory.c
│   │   ├── secure_memory.h
│   │   └── tests/
│   │       └── test_secure_memory.c
│   │
│   ├── pqc-engine/
│   │   ├── c-engine/
│   │   │   ├── crypto.c
│   │   │   └── crypto.h
│   │   └── src/
│   │       ├── encrypted_file.rs
│   │       ├── encryption.rs
│   │       ├── ffi.rs
│   │       ├── key_derivation.rs
│   │       └── safe.rs
│   │
│   └── src/
│       ├── bin/
│       │   ├── ffi_demo.rs
│       │   └── pqc_demo.rs
│       ├── cli/
│       │   └── mod.rs
│       ├── vault/
│       │   ├── file_storage.rs
│       │   ├── file_transaction.rs
│       │   ├── initialization.rs
│       │   ├── key_manager.rs
│       │   ├── key_storage.rs
│       │   ├── metadata.rs
│       │   └── mod.rs
│       ├── file_metadata.rs
│       ├── lib.rs
│       └── main.rs
│
└── README.md
```

## Architecture

QuantumVault consists of several cooperating components.

### 1. Cryptographic Engine

The cryptographic engine provides post-quantum key encapsulation and symmetric encryption.

- ML-KEM-768 establishes shared secrets using post-quantum key encapsulation.
- HKDF-SHA256 derives encryption keys from cryptographic material.
- AES-256-GCM encrypts and authenticates file contents.

### 2. Secure Memory Management

The C secure-memory implementation provides:

- Memory allocation using `mmap`.
- Memory locking using `mlock`.
- Explicit memory cleansing before release.
- Rust integration through FFI.

The implementation fails closed when secure memory locking cannot be established.

### 3. Vault Management

The vault management component handles:

- Vault initialization.
- Master-password-based key derivation.
- Cryptographic key storage and retrieval.
- Vault metadata management.
- Vault validation and unlocking.

### 4. Virtual Filesystem

The FUSE-based filesystem exposes encrypted vault contents through a normal directory interface.

Users can interact with files through familiar filesystem operations instead of manually handling encrypted files.

### 5. File Metadata and Transactions

QuantumVault maintains separate metadata files for stored files.

Transactional operations use staging files, backups, and journal records to support recovery from interrupted file operations.

## Storage Design

The vault uses separate locations for encrypted file data and metadata.

| File type | Purpose |
|---|---|
| `metadata.bin` | Vault-level metadata |
| `.qv` | Encrypted file data |
| `.qvm` | Associated file metadata |
| `.journal` | Transaction recovery information |
| `.staging` / `.backup` | Temporary transaction files |

The virtual filesystem presents regular filenames to the user while the underlying vault stores encrypted representations.

## Prerequisites

The following dependencies are required:

- Rust and Cargo.
- A C compiler such as GCC.
- CMake.
- pkg-config.
- FUSE 3 development libraries.
- Open Quantum Safe liboqs, including its headers and shared library.
- Linux environment with FUSE support.

For Ubuntu or WSL Ubuntu, install the standard development tools:

```bash
sudo apt update

sudo apt install -y \
    build-essential \
    cmake \
    pkg-config \
    libfuse3-dev \
    fuse3 \
    git
```

Install Rust using rustup if it is not already installed:

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
source "$HOME/.cargo/env"
```

Install Open Quantum Safe liboqs separately. Ensure that `oqs/oqs.h` and `liboqs.so` are available to the compiler and linker.

The current build configuration expects liboqs to be available under `/usr/local` unless its build configuration is updated.

## Building the Project

Clone the repository:

```bash
git clone https://github.com/adhibaluadhi123-png/QuantumVault.git

cd QuantumVault/filesystem
```

Build the project:

```bash
cargo build
```

For an optimized release build:

```bash
cargo build --release
```

## Running Tests

Run formatting:

```bash
cargo fmt
```

Check compilation:

```bash
cargo check
```

Run the Rust test suite:

```bash
cargo test
```

The test suite covers cryptographic operations, key derivation, secure-memory handling, encrypted file operations, and transaction-related functionality.

## Using QuantumVault

All commands below are run from the `filesystem` directory.

### 1. Initialize a Vault

```bash
cargo run -- init ~/quantumvault
```

QuantumVault prompts for a master password.

Initialization creates the vault directory and its vault metadata and stores the cryptographic key material.

### 2. Create a Mount Point

```bash
mkdir -p ~/quantumvault_mount
```

The mount point must already exist and be a directory.

### 3. Mount the Vault

```bash
cargo run -- mount ~/quantumvault ~/quantumvault_mount
```

Enter the master password when prompted.

After successful unlocking, QuantumVault starts the FUSE filesystem.

### 4. Access Files

In another terminal, interact with the mounted filesystem:

```bash
ls -la ~/quantumvault_mount
```

Create a file:

```bash
echo "Confidential QuantumVault data" > ~/quantumvault_mount/example.txt
```

Read a file:

```bash
cat ~/quantumvault_mount/example.txt
```

List files:

```bash
ls ~/quantumvault_mount
```

The filesystem handles encryption and storage operations internally.

### 5. Unmount the Vault

```bash
cargo run -- umount ~/quantumvault_mount
```

The CLI uses `fusermount3 -u` to unmount the filesystem.

## Command Reference

| Command | Description |
|---|---|
| `quantumvault init <vault_path>` | Initialize a new vault |
| `quantumvault mount <vault_path> <mount_point>` | Unlock and mount an existing vault |
| `quantumvault umount <mount_point>` | Unmount the filesystem |

Equivalent commands using Cargo:

```bash
cargo run -- init <vault_path>

cargo run -- mount <vault_path> <mount_point>

cargo run -- umount <mount_point>
```

## Security Considerations

QuantumVault incorporates multiple security mechanisms:

1. **Post-quantum cryptography:** ML-KEM-768 provides post-quantum key encapsulation.
2. **Authenticated encryption:** AES-256-GCM protects file confidentiality and integrity.
3. **Password-based key derivation:** Argon2id is used in the master-password key derivation process.
4. **Key derivation:** HKDF-SHA256 derives cryptographic keys.
5. **Secure memory:** Sensitive cryptographic buffers use a C-based memory management implementation.
6. **Password handling:** Password input is hidden and the password string is wrapped using Rust's `Zeroizing` type.
7. **Transaction recovery:** Journaling and recovery mechanisms help handle interrupted file operations.

**Important limitations:** Secure memory locking and cleansing do not guarantee that all sensitive data is absent from process memory, swap, crash dumps, or filesystem caches. The current filesystem also maintains a plaintext in-memory file cache. Transaction recovery mechanisms should not be interpreted as a formal guarantee of crash consistency on every filesystem or storage platform.

## Current Development Status

QuantumVault is an actively developed academic and engineering project.

The current implementation includes:

- ML-KEM-768 cryptographic integration.
- AES-256-GCM encryption and decryption.
- Rust-C FFI integration.
- Secure-memory allocation and cleansing.
- Vault initialization and key management.
- FUSE-based virtual filesystem.
- Encrypted file storage and metadata management.
- Transactional file operations and recovery.

## Future Improvements

Potential areas for further development include:

- Stronger memory isolation and plaintext lifetime management.
- Expanded fault-injection and crash-recovery testing.
- Performance optimization for large files.
- Additional filesystem compatibility testing.
- More comprehensive security auditing.
- Improved key rotation and backup mechanisms.
