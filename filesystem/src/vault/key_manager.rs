use crate::encryption::{
    encrypt_data,
    decrypt_data_secure,
    EncryptedData,
};

use hkdf::Hkdf;
use sha2::Sha256;

use crate::safe::{
    mlkem768_get_sizes,
    mlkem768_keypair,
    CryptoError,
    MlKem768KeyPair,
    SecretBytes,
};

const KEY_LENGTH: usize = 32;

const PRIVATE_KEY_CONTEXT: &[u8] =
    b"QuantumVault-MLKEM-Private-Key-Protection-v1";

/// Generate an ML-KEM-768 public/private key pair.
pub fn generate_vault_keypair(
) -> Result<MlKem768KeyPair, CryptoError> {
    let (public_key_size, private_key_size, _, _) =
        mlkem768_get_sizes()?;

    let keypair = mlkem768_keypair()?;

    if keypair.public_key.len() != public_key_size
        || keypair.secret_key.len() != private_key_size
    {
        return Err(CryptoError::InvalidLength);
    }

    Ok(keypair)
}

/// Derive a separate key for encrypting the ML-KEM private key.
pub fn derive_private_key_encryption_key(
    master_key: &[u8],
    salt: &[u8],
) -> Result<SecretBytes, &'static str> {

    if master_key.len() != KEY_LENGTH {
        return Err("Master key must be 32 bytes");
    }

    if salt.is_empty() {
        return Err("Salt cannot be empty");
    }

    let hkdf = Hkdf::<Sha256>::new(
        Some(salt),
        master_key,
    );

    let mut derived_key = SecretBytes::try_new(KEY_LENGTH)
        .map_err(|_| "Secure memory allocation failed")?;

    hkdf.expand(
        PRIVATE_KEY_CONTEXT,
        derived_key.as_mut_slice(),
    )
    .map_err(|_| "Key derivation failed")?;

    Ok(derived_key)
}

/// Encrypt an ML-KEM private key for vault storage.
pub fn encrypt_private_key(
    encryption_key: &[u8],
    private_key: &SecretBytes,
) -> Result<EncryptedData, &'static str> {

    if private_key.len() != 2400 {
        return Err("Invalid ML-KEM-768 private key length");
    }

    encrypt_data(
        encryption_key,
        private_key.as_slice(),
    )
}

pub fn decrypt_private_key(
    encryption_key: &[u8],
    encrypted_data: &EncryptedData,
) -> Result<SecretBytes, String> {

    let private_key = decrypt_data_secure(
        encryption_key,
        encrypted_data,
    )?;

    if private_key.len() != 2400 {
        return Err("Invalid decrypted private key length".to_string());
    }

    Ok(private_key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_vault_keypair_generation() {
        let keypair = generate_vault_keypair().unwrap();

        assert_eq!(keypair.public_key.len(), 1184);
        assert_eq!(keypair.secret_key.len(), 2400);
    }

    #[test]
    fn test_private_key_encryption_key_length() {
        let master_key = [7u8; 32];
        let salt = [9u8; 16];

        let key = derive_private_key_encryption_key(
            &master_key,
            &salt,
        ).unwrap();

        assert_eq!(key.len(), 32);
    }

    #[test]
    fn test_same_inputs_produce_same_key() {
        let master_key = [7u8; 32];
        let salt = [9u8; 16];

        let key1 = derive_private_key_encryption_key(
            &master_key,
            &salt,
        ).unwrap();

        let key2 = derive_private_key_encryption_key(
            &master_key,
            &salt,
        ).unwrap();

        assert_eq!(key1.as_slice(), key2.as_slice());
    }

    #[test]
    fn test_different_salts_produce_different_keys() {
        let master_key = [7u8; 32];

        let salt1 = [9u8; 16];
        let salt2 = [8u8; 16];

        let key1 = derive_private_key_encryption_key(
            &master_key,
            &salt1,
        ).unwrap();

        let key2 = derive_private_key_encryption_key(
            &master_key,
            &salt2,
        ).unwrap();

        assert_ne!(key1.as_slice(), key2.as_slice());
    }

    #[test]
    fn test_invalid_master_key_length() {
        let master_key = [7u8; 16];
        let salt = [9u8; 16];

        let result = derive_private_key_encryption_key(
            &master_key,
            &salt,
        );

        assert!(result.is_err());
    }

    #[test]
    fn test_empty_salt_rejected() {
        let master_key = [7u8; 32];

        let result = derive_private_key_encryption_key(
            &master_key,
            &[],
        );

        assert!(result.is_err());
    }
    
    #[test]
    fn test_private_key_encryption_and_decryption() {
        let keypair = generate_vault_keypair().unwrap();

        let master_key = [7u8; 32];
        let salt = [9u8; 16];

        let encryption_key =
            derive_private_key_encryption_key(
                &master_key,
                &salt,
            ).unwrap();

        let encrypted = encrypt_private_key(
            encryption_key.as_slice(),
            &keypair.secret_key,
        ).unwrap();

        let decrypted = decrypt_private_key(
            encryption_key.as_slice(),
            &encrypted,
        ).unwrap();

        assert_eq!(
            decrypted.as_slice(),
            keypair.secret_key.as_slice()
        );
    }

    #[test]
    fn test_wrong_key_rejected() {
        let keypair = generate_vault_keypair().unwrap();

        let encryption_key = [7u8; 32];
        let wrong_key = [8u8; 32];

        let encrypted = encrypt_private_key(
            &encryption_key,
            &keypair.secret_key,
        ).unwrap();

        let result = decrypt_private_key(
            &wrong_key,
            &encrypted,
        );

        assert!(result.is_err());
    }

    #[test]
    fn test_tampered_private_key_ciphertext_rejected() {
        let keypair = generate_vault_keypair().unwrap();

        let encryption_key = [7u8; 32];

        let mut encrypted = encrypt_private_key(
            &encryption_key,
            &keypair.secret_key,
        ).unwrap();

        encrypted.ciphertext[0] ^= 1;

        let result = decrypt_private_key(
            &encryption_key,
            &encrypted,
        );

        assert!(result.is_err());
    }

}
