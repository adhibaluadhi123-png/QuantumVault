use serde::{Deserialize, Serialize};
use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm,
    Nonce,
};

use rand::{rngs::OsRng, RngCore};

const NONCE_LENGTH: usize = 12;

#[derive(Serialize, Deserialize)]
pub struct EncryptedData {
    pub nonce: [u8; NONCE_LENGTH],
    pub ciphertext: Vec<u8>,
}

// AES-256-GCM encryption
pub fn encrypt_data(
    key: &[u8],
    plaintext: &[u8],
) -> Result<EncryptedData, &'static str> {

    // Initialize AES-256-GCM using the 32-byte key.
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|_| "Invalid AES-256 key length")?;

    // Generate a fresh cryptographically secure nonce.
    let mut nonce_bytes = [0u8; NONCE_LENGTH];
    OsRng.fill_bytes(&mut nonce_bytes);

    let nonce = Nonce::from_slice(&nonce_bytes);

    // Encrypt and authenticate the plaintext.
    let ciphertext = cipher
        .encrypt(nonce, plaintext)
        .map_err(|_| "Encryption failed")?;

    Ok(EncryptedData {
        nonce: nonce_bytes,
        ciphertext,
    })
}

// AES-256-GCM decryption
pub fn decrypt_data(
    key: &[u8],
    encrypted_data: &EncryptedData,
) -> Result<Vec<u8>, &'static str> {

    // Initialize AES-256-GCM.
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|_| "Invalid AES-256 key length")?;

    let nonce = Nonce::from_slice(&encrypted_data.nonce);

    // Decrypt and verify the authentication tag.
    let plaintext = cipher
        .decrypt(nonce, encrypted_data.ciphertext.as_ref())
        .map_err(|_| "Decryption or authentication failed")?;

    Ok(plaintext)
}


/// Decrypt encrypted data directly into locked secure memory.
pub fn decrypt_data_secure(
    key: &[u8],
    encrypted_data: &EncryptedData,
) -> Result<crate::safe::SecretBytes, String> {

    use aes_gcm::aead::AeadInPlace;

    const TAG_LENGTH: usize = 16;

    if encrypted_data.ciphertext.len() < TAG_LENGTH {
        return Err("Invalid ciphertext length".to_string());
    }

    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|_| "Invalid AES-256 key length".to_string())?;

    let ciphertext_length =
        encrypted_data.ciphertext.len() - TAG_LENGTH;

    // Allocate secure memory for ciphertext.
    let mut secure_buffer =
        crate::safe::SecretBytes::try_new(
            encrypted_data.ciphertext.len()
        )
        .map_err(|e| format!("Secure memory allocation failed: {e:?}"))?;

    // Copy ciphertext into locked memory.
    secure_buffer
        .as_mut_slice()
        .copy_from_slice(&encrypted_data.ciphertext);

    let (ciphertext, tag_bytes) =
        secure_buffer.as_mut_slice()
            .split_at_mut(ciphertext_length);

    let tag = aes_gcm::Tag::clone_from_slice(tag_bytes);

    let nonce = Nonce::from_slice(&encrypted_data.nonce);

    // Decrypt directly inside secure memory.
    cipher.decrypt_in_place_detached(
        nonce,
        b"",
        ciphertext,
        &tag,
    ).map_err(|_| {
        "Decryption or authentication failed".to_string()
    })?;

    // Remove the authentication-tag region from the visible buffer.
    secure_buffer
        .truncate(ciphertext_length)
        .map_err(|e| format!("Secure buffer adjustment failed: {e:?}"))?;

    Ok(secure_buffer)
}
  
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_encryption_and_decryption() {
        let key = [7u8; 32];
        let plaintext = b"QuantumVault secure file";

        let encrypted = encrypt_data(&key, plaintext).unwrap();

        let decrypted = decrypt_data(&key, &encrypted).unwrap();

        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn test_invalid_key_length() {
        let key = [7u8; 16];
        let plaintext = b"Test data";

        let result = encrypt_data(&key, plaintext);

        assert!(result.is_err());
    }

    #[test]
    fn test_wrong_key_rejected() {
        let key1 = [7u8; 32];
        let key2 = [8u8; 32];

        let plaintext = b"Secret data";

        let encrypted = encrypt_data(&key1, plaintext).unwrap();

        let result = decrypt_data(&key2, &encrypted);

        assert!(result.is_err());
    }

    #[test]
    fn test_tampered_ciphertext_rejected() {
        let key = [7u8; 32];
        let plaintext = b"Important file data";

        let mut encrypted = encrypt_data(&key, plaintext).unwrap();

        encrypted.ciphertext[0] ^= 1;

        let result = decrypt_data(&key, &encrypted);

        assert!(result.is_err());
    }
}
