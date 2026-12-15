use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

use crate::encryption::EncryptedData;
use crate::safe::SecretBytes;

use super::key_manager::{
    generate_vault_keypair,
    derive_private_key_encryption_key,
    encrypt_private_key,
    decrypt_private_key,
};
use super::metadata::VaultMetadata;

const PUBLIC_KEY_FILE: &str = "public_key.bin";
const PRIVATE_KEY_FILE: &str = "encrypted_private_key.bin";

/// Store the generated ML-KEM-768 key pair.
/// The private key is encrypted before being written to disk.
pub fn store_vault_keys(
    vault_path: &Path,
    master_key: &[u8],
) -> Result<(), String> {

    let metadata_path = vault_path.join("metadata.bin");

    let metadata_bytes = fs::read(&metadata_path)
        .map_err(|e| format!("Metadata read failed: {e}"))?;

    let metadata: VaultMetadata =
        bincode::deserialize(&metadata_bytes)
            .map_err(|e| format!("Metadata deserialization failed: {e}"))?;

    if metadata.version != super::metadata::VAULT_VERSION
        || metadata.salt.len() != 16
    {
        return Err("Unsupported vault metadata".to_string());
    }

    let encryption_key = derive_private_key_encryption_key(
        master_key,
        &metadata.salt,
    ).map_err(|e| e.to_string())?;

    let keypair = generate_vault_keypair()
        .map_err(|e| format!("Key generation failed: {e:?}"))?;

    let encrypted_private_key = encrypt_private_key(
        encryption_key.as_slice(),
        &keypair.secret_key,
    ).map_err(|e| e.to_string())?;

    let public_key_path = vault_path.join(PUBLIC_KEY_FILE);
    let private_key_path = vault_path.join(PRIVATE_KEY_FILE);

    let public_temp = vault_path.join("public_key.tmp");
    let private_temp = vault_path.join("encrypted_private_key.tmp");

    let private_bytes = bincode::serialize(&encrypted_private_key)
        .map_err(|e| format!("Private key serialization failed: {e}"))?;

    write_new_file(&public_temp, &keypair.public_key)?;

    if let Err(error) = write_new_file(&private_temp, &private_bytes) {
        let _ = fs::remove_file(&public_temp);
        return Err(error);
    }

    if public_key_path.exists() || private_key_path.exists() {
        let _ = fs::remove_file(&public_temp);
        let _ = fs::remove_file(&private_temp);
        return Err("Vault keys already exist".to_string());
    }

    if let Err(e) = fs::rename(&public_temp, &public_key_path) {
        let _ = fs::remove_file(&public_temp);
        let _ = fs::remove_file(&private_temp);
        return Err(format!("Public key storage failed: {e}"));
    }

    if let Err(e) = fs::rename(&private_temp, &private_key_path) {
        let _ = fs::remove_file(&public_key_path);
        let _ = fs::remove_file(&private_temp);
        return Err(format!("Private key storage failed: {e}"));
    }

    Ok(())
}

/// Write a new file without overwriting an existing file.
fn write_new_file(
    path: &Path,
    contents: &[u8],
) -> Result<(), String> {

    let mut options = OpenOptions::new();
    options.write(true).create_new(true);

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }

    let mut file = options.open(path)
        .map_err(|e| format!("File creation failed: {e}"))?;

    file.write_all(contents)
        .and_then(|_| file.sync_all())
        .map_err(|e| format!("File writing failed: {e}"))?;

    Ok(())
}

/// Load the public key and decrypt the private key.
pub fn load_vault_keys(
    vault_path: &Path,
    master_key: &[u8],
) -> Result<(Vec<u8>, SecretBytes), String> {

    let metadata_bytes = fs::read(vault_path.join("metadata.bin"))
        .map_err(|e| format!("Metadata read failed: {e}"))?;

    let metadata: VaultMetadata =
        bincode::deserialize(&metadata_bytes)
            .map_err(|e| format!("Metadata deserialization failed: {e}"))?;

    if metadata.version != super::metadata::VAULT_VERSION
        || metadata.salt.len() != 16
    {
        return Err("Unsupported vault metadata".to_string());
    }

    let public_key = fs::read(vault_path.join(PUBLIC_KEY_FILE))
        .map_err(|e| format!("Public key read failed: {e}"))?;

    if public_key.len() != 1184 {
        return Err("Invalid ML-KEM-768 public key length".to_string());
    }

    let encrypted_bytes =
        fs::read(vault_path.join(PRIVATE_KEY_FILE))
            .map_err(|e| format!("Encrypted private key read failed: {e}"))?;

    let encrypted_private_key: EncryptedData =
        bincode::deserialize(&encrypted_bytes)
            .map_err(|e| format!("Encrypted private key deserialization failed: {e}"))?;

    let encryption_key = derive_private_key_encryption_key(
        master_key,
        &metadata.salt,
    ).map_err(|e| e.to_string())?;

    let private_key = decrypt_private_key(
        encryption_key.as_slice(),
        &encrypted_private_key,
    )?;

    Ok((public_key, private_key))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    use crate::vault::initialization::initialize_vault;

    fn create_test_vault() -> (std::path::PathBuf, SecretBytes) {
        let unique_id = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();

        let path = std::env::temp_dir().join(
            format!("quantumvault_storage_test_{unique_id}")
        );

        let master_key = initialize_vault(
            &path,
            b"QuantumVaultTestPassword",
        ).unwrap();

        (path, master_key)
    }

    #[test]
    fn test_store_and_load_vault_keys() {
        let (path, master_key) = create_test_vault();

        let result = store_vault_keys(
            &path,
            master_key.as_slice(),
        );

        assert!(result.is_ok());

        assert!(path.join("public_key.bin").exists());
        assert!(path.join("encrypted_private_key.bin").exists());

        let (public_key, private_key) = load_vault_keys(
            &path,
            master_key.as_slice(),
        ).unwrap();

        assert_eq!(public_key.len(), 1184);
        assert_eq!(private_key.len(), 2400);

        let _ = fs::remove_dir_all(&path);
    }

    #[test]
    fn test_wrong_master_key_rejected() {
        let (path, master_key) = create_test_vault();

        store_vault_keys(
            &path,
            master_key.as_slice(),
        ).unwrap();

        let wrong_key = [0xAA; 32];

        let result = load_vault_keys(
            &path,
            &wrong_key,
        );

        assert!(result.is_err());

        let _ = fs::remove_dir_all(&path);
    }

    #[test]
    fn test_tampered_encrypted_private_key_rejected() {
        let (path, master_key) = create_test_vault();

        store_vault_keys(
            &path,
            master_key.as_slice(),
        ).unwrap();

        let private_key_path =
            path.join("encrypted_private_key.bin");

        let mut encrypted_bytes =
            fs::read(&private_key_path).unwrap();

        let last_index = encrypted_bytes.len() - 1;
        encrypted_bytes[last_index] ^= 1;

        fs::write(
            &private_key_path,
            encrypted_bytes,
        ).unwrap();

        let result = load_vault_keys(
            &path,
            master_key.as_slice(),
        );

        assert!(result.is_err());

        let _ = fs::remove_dir_all(&path);
    }

    #[test]
    fn test_private_key_is_not_stored_as_plaintext() {
        let (path, master_key) = create_test_vault();

        store_vault_keys(
            &path,
            master_key.as_slice(),
        ).unwrap();

        let (_, private_key) = load_vault_keys(
            &path,
            master_key.as_slice(),
        ).unwrap();

        let stored_bytes = fs::read(
            path.join("encrypted_private_key.bin")
        ).unwrap();

        assert!(
            !stored_bytes
                .windows(private_key.len())
                .any(|window| window == private_key.as_slice())
        );

        let _ = fs::remove_dir_all(&path);
    }
}
