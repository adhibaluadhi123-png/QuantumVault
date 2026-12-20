
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use rand::{rngs::OsRng, RngCore};

use crate::encrypted_file::EncryptedFile;
use crate::encryption::{decrypt_data_secure, encrypt_data};
use crate::key_derivation::derive_encryption_key;
use crate::safe::{
    mlkem768_decapsulate,
    mlkem768_encapsulate,
    SecretBytes,
};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Debug)]
pub enum FileStorageError {
    Io(String),
    Crypto(String),
    InvalidData(String),
}

impl From<std::io::Error> for FileStorageError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error.to_string())
    }
}

// Encrypts file contents and stores the encrypted file on disk.
pub fn store_encrypted_file(
    path: &Path,
    plaintext: &[u8],
    public_key: &[u8],
) -> Result<(), FileStorageError> {
    // Generate a fresh ML-KEM shared secret.
    let encapsulation = mlkem768_encapsulate(public_key)
        .map_err(|e| FileStorageError::Crypto(format!("{e:?}")))?;

    // Generate a fresh HKDF salt.
    let mut salt = [0u8; 32];
    OsRng.fill_bytes(&mut salt);

    // Derive the AES-256 encryption key.
    let encryption_key = derive_encryption_key(
        encapsulation.shared_secret.as_slice(),
        &salt,
    )
    .map_err(|e| FileStorageError::Crypto(e.to_string()))?;

    // Encrypt the file contents.
    let encrypted_data = encrypt_data(
        encryption_key.as_slice(),
        plaintext,
    )
    .map_err(|e| FileStorageError::Crypto(e.to_string()))?;

    // Build the serialized encrypted-file structure.
    let encrypted_file = EncryptedFile::new(
        encapsulation.ciphertext,
        salt,
        encrypted_data,
    );

    let serialized = encrypted_file
        .to_bytes()
        .map_err(|e| FileStorageError::InvalidData(format!("{e:?}")))?;

    // Write through a unique temporary file before replacing the target.
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;

    let filename = path
        .file_name()
        .ok_or_else(|| FileStorageError::InvalidData(
            "Invalid storage path".to_string()
        ))?
        .to_string_lossy();

    let counter = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let temp_path = parent.join(format!(
        ".{filename}.{}.{}.tmp",
        std::process::id(),
        counter
    ));

    let write_result = (|| -> Result<(), FileStorageError> {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);

        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }

        let mut temp_file = options.open(&temp_path)?;
        temp_file.write_all(&serialized)?;
        temp_file.sync_all()?;
        drop(temp_file);

        fs::rename(&temp_path, path)?;

        Ok(())
    })();

    if write_result.is_err() {
        let _ = fs::remove_file(&temp_path);
    }

    write_result
}

// Reads an encrypted file and decrypts it into secure memory.
pub fn load_encrypted_file(
    path: &Path,
    secret_key: &SecretBytes,
) -> Result<SecretBytes, FileStorageError> {
    // Check file size before reading it into memory.
    const MAX_ENCRYPTED_FILE_SIZE: u64 = 1024 * 1024 * 1024;

    let file_metadata = fs::metadata(path)?;

    if !file_metadata.is_file() {
        return Err(FileStorageError::InvalidData(
            "Storage path is not a regular file".to_string()
        ));
    }

    if file_metadata.len() > MAX_ENCRYPTED_FILE_SIZE {
        return Err(FileStorageError::InvalidData(
            "Encrypted file exceeds the maximum supported size".to_string()
        ));
    }

    let bytes = fs::read(path)?;
    let encrypted_file = EncryptedFile::from_bytes(&bytes)
        .map_err(|e| FileStorageError::InvalidData(format!("{e:?}")))?;

    // Recover the shared secret using the vault's private key.
    let shared_secret = mlkem768_decapsulate(
        &encrypted_file.kem_ciphertext,
        secret_key,
    )
    .map_err(|e| FileStorageError::Crypto(format!("{e:?}")))?;

    // Re-derive the AES key.
    let encryption_key = derive_encryption_key(
        shared_secret.as_slice(),
        &encrypted_file.salt,
    )
    .map_err(|e| FileStorageError::Crypto(e.to_string()))?;

    // Authenticate and decrypt into secure memory.
    decrypt_data_secure(
        encryption_key.as_slice(),
        &encrypted_file.encrypted_data,
    )
    .map_err(FileStorageError::Crypto)
}


#[cfg(test)]
mod tests {
    use super::*;
    use crate::safe::mlkem768_keypair;

    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn test_file_path(name: &str) -> std::path::PathBuf {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();

        std::env::temp_dir().join(format!(
            "quantumvault_{}_{}_{}",
            name,
            std::process::id(),
            unique
        ))
    }

    #[test]
    fn test_encrypted_file_storage_and_loading() {
        let keypair = mlkem768_keypair().unwrap();

        let path = test_file_path("roundtrip");
        let plaintext = b"QuantumVault encrypted file test";

        store_encrypted_file(
            &path,
            plaintext,
            &keypair.public_key,
        )
        .unwrap();

        // The stored file must not contain the plaintext.
        let stored_bytes = fs::read(&path).unwrap();
        assert!(!stored_bytes.windows(plaintext.len())
            .any(|window| window == plaintext));

        let decrypted = load_encrypted_file(
            &path,
            &keypair.secret_key,
        )
        .unwrap();

        assert_eq!(decrypted.as_slice(), plaintext);

        fs::remove_file(path).unwrap();
    }

    #[test]
    fn test_wrong_private_key_rejected() {
        let correct_keypair = mlkem768_keypair().unwrap();
        let wrong_keypair = mlkem768_keypair().unwrap();

        let path = test_file_path("wrong_key");
        let plaintext = b"Confidential QuantumVault data";

        store_encrypted_file(
            &path,
            plaintext,
            &correct_keypair.public_key,
        )
        .unwrap();

        let result = load_encrypted_file(
            &path,
            &wrong_keypair.secret_key,
        );

        assert!(result.is_err());

        fs::remove_file(path).unwrap();
    }

    #[test]
    fn test_corrupted_encrypted_file_rejected() {
        let keypair = mlkem768_keypair().unwrap();

        let path = test_file_path("corrupted");
        let plaintext = b"Data that must be protected";

        store_encrypted_file(
            &path,
            plaintext,
            &keypair.public_key,
        )
        .unwrap();

        let mut stored_bytes = fs::read(&path).unwrap();

        // Modify the final byte of the serialized encrypted file.
        let last_index = stored_bytes.len() - 1;
        stored_bytes[last_index] ^= 0x01;

        fs::write(&path, &stored_bytes).unwrap();

        let result = load_encrypted_file(
            &path,
            &keypair.secret_key,
        );

        assert!(result.is_err());

        fs::remove_file(path).unwrap();
    }
}
