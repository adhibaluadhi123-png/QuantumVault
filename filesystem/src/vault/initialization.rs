use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

use super::metadata::VaultMetadata;

use rand::RngCore;
use rand::rngs::OsRng;

use argon2::{Algorithm, Argon2, Params, Version};

use crate::safe::SecretBytes;

use super::metadata::{ARGON2_MEMORY_COST, ARGON2_PARALLELISM, ARGON2_TIME_COST};

const MASTER_KEY_LENGTH: usize = 32;
const SALT_LENGTH: usize = 16;

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};

/// Derive a 256-bit master key from a password and salt.
pub fn derive_master_key(password: &[u8], salt: &[u8]) -> Result<SecretBytes, String> {
    if password.is_empty() {
        return Err("Master password cannot be empty".to_string());
    }

    if salt.len() != SALT_LENGTH {
        return Err("Invalid salt length".to_string());
    }

    let params = Params::new(
        ARGON2_MEMORY_COST,
        ARGON2_TIME_COST,
        ARGON2_PARALLELISM,
        Some(MASTER_KEY_LENGTH),
    )
    .map_err(|e| format!("Invalid Argon2 parameters: {e}"))?;

    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    let mut master_key = SecretBytes::try_new(MASTER_KEY_LENGTH)
        .map_err(|e| format!("Secure memory allocation failed: {e:?}"))?;

    argon2
        .hash_password_into(password, salt, master_key.as_mut_slice())
        .map_err(|e| format!("Master-key derivation failed: {e}"))?;

    Ok(master_key)
}

/// Generate a cryptographically secure 16-byte salt.
pub fn generate_salt() -> [u8; 16] {
    let mut salt = [0u8; 16];

    OsRng.fill_bytes(&mut salt);

    salt
}

/// Initialize a new QuantumVault.

/// Creates the vault directory and metadata file with restrictive
/// permissions, then returns the derived master key.
/// The password is never stored.

pub fn initialize_vault(vault_path: &Path, password: &[u8]) -> Result<SecretBytes, String> {
    if password.is_empty() {
        return Err("Master password cannot be empty".to_string());
    }

    // Do not overwrite an existing vault.
    if vault_path.exists() {
        return Err("Vault already exists".to_string());
    }

    // Create parent directories if necessary.
    #[cfg(unix)]
    {
        if let Some(parent) = vault_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)
                .map_err(|e| format!("Parent directory creation failed: {e}"))?;
        }
    }

    // Generate a fresh random salt.
    let salt = generate_salt();

    // Derive the master key using Argon2id.
    let master_key = derive_master_key(password, &salt)?;

    // Create and serialize vault metadata.
    let metadata = VaultMetadata::new(salt.to_vec());

    let encoded =
        bincode::serialize(&metadata).map_err(|e| format!("Metadata serialization failed: {e}"))?;

    // Create the vault directory exactly once.
    #[cfg(unix)]
    {
        let mut builder = fs::DirBuilder::new();
        builder.mode(0o700);

        builder
            .create(vault_path)
            .map_err(|e| format!("Vault directory creation failed: {e}"))?;
    }

    #[cfg(not(unix))]
    {
        fs::create_dir(vault_path).map_err(|e| format!("Vault directory creation failed: {e}"))?;
    }

    // Create metadata.bin with restrictive permissions.
    let metadata_path = vault_path.join("metadata.bin");

    let mut options = OpenOptions::new();
    options.write(true).create_new(true);

    #[cfg(unix)]
    options.mode(0o600);

    let mut file = match options.open(&metadata_path) {
        Ok(file) => file,
        Err(e) => {
            let _ = fs::remove_dir(vault_path);
            return Err(format!("Metadata file creation failed: {e}"));
        }
    };

    if let Err(e) = file.write_all(&encoded).and_then(|_| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&metadata_path);
        let _ = fs::remove_dir(vault_path);

        return Err(format!("Metadata writing failed: {e}"));
    }

    Ok(master_key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_master_key_derivation() {
        let password = b"QuantumVaultTestPassword";
        let salt = [7u8; 16];

        let key = derive_master_key(password, &salt).unwrap();

        assert_eq!(key.len(), 32);
        //assert_eq!(key.buffer.locked, 1);
    }

    #[test]
    fn test_empty_password_rejected() {
        let salt = [7u8; 16];

        let result = derive_master_key(b"", &salt);

        assert!(result.is_err());
    }

    #[test]
    fn test_invalid_salt_rejected() {
        let password = b"QuantumVaultTestPassword";
        let salt = [7u8; 8];

        let result = derive_master_key(password, &salt);

        assert!(result.is_err());
    }

    #[test]
    fn test_same_password_and_salt_produce_same_key() {
        let password = b"QuantumVaultTestPassword";
        let salt = [7u8; 16];

        let key1 = derive_master_key(password, &salt).unwrap();
        let key2 = derive_master_key(password, &salt).unwrap();

        assert_eq!(key1.as_slice(), key2.as_slice());
    }
    #[test]
    fn test_salt_length() {
        let salt = generate_salt();

        assert_eq!(salt.len(), 16);
    }

    #[test]
    fn test_salts_are_different() {
        let salt1 = generate_salt();
        let salt2 = generate_salt();

        assert_ne!(salt1, salt2);
    }
    #[test]
    fn test_vault_initialization() {
        let path = std::env::temp_dir().join(format!("quantumvault_test_{}", std::process::id()));

        let _ = std::fs::remove_dir_all(&path);

        let result = initialize_vault(&path, b"QuantumVaultTestPassword");

        assert!(result.is_ok());

        let metadata_path = path.join("metadata.bin");
        assert!(metadata_path.exists());

        let metadata_bytes = std::fs::read(&metadata_path).unwrap();

        let metadata: VaultMetadata = bincode::deserialize(&metadata_bytes).unwrap();

        assert_eq!(metadata.salt.len(), 16);

        let _ = std::fs::remove_dir_all(&path);
    }

    #[test]
    fn test_existing_vault_rejected() {
        let path =
            std::env::temp_dir().join(format!("quantumvault_existing_{}", std::process::id()));

        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();

        let result = initialize_vault(&path, b"QuantumVaultTestPassword");

        assert!(result.is_err());

        let _ = std::fs::remove_dir_all(&path);
    }

    #[test]
    fn test_empty_password_initialization_rejected() {
        let path = std::env::temp_dir().join(format!("quantumvault_empty_{}", std::process::id()));

        let _ = std::fs::remove_dir_all(&path);

        let result = initialize_vault(&path, b"");

        assert!(result.is_err());
        assert!(!path.exists());
    }
}
