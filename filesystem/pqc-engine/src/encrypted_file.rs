
use serde::{Deserialize, Serialize};
use crate::encryption::EncryptedData;

// Current encrypted file format version.
pub const FORMAT_VERSION: u8 = 1;

// ML-KEM-768 ciphertext length.
const KEM_CIPHERTEXT_LENGTH: usize = 1088;

// Structure representing an encrypted QuantumVault file.
#[derive(Serialize, Deserialize)]
pub struct EncryptedFile {
    pub version: u8,

    // ML-KEM-768 encapsulation ciphertext.
    pub kem_ciphertext: Vec<u8>,

    // HKDF salt used for encryption key derivation.
    pub salt: [u8; 32],

    // AES-256-GCM nonce and encrypted content.
    pub encrypted_data: EncryptedData,
}

#[derive(Debug)]
pub enum EncryptedFileError {
    Serialization(String),
    UnsupportedVersion(u8),
    InvalidKemCiphertextLength(usize),
}

impl EncryptedFile {
    pub fn new(
        kem_ciphertext: Vec<u8>,
        salt: [u8; 32],
        encrypted_data: EncryptedData,
    ) -> Self {
        Self {
            version: FORMAT_VERSION,
            kem_ciphertext,
            salt,
            encrypted_data,
        }
    }

    // Convert the encrypted file structure into bytes.
    pub fn to_bytes(&self) -> Result<Vec<u8>, EncryptedFileError> {
        if self.version != FORMAT_VERSION {
            return Err(EncryptedFileError::UnsupportedVersion(self.version));
        }

        if self.kem_ciphertext.len() != KEM_CIPHERTEXT_LENGTH {
            return Err(EncryptedFileError::InvalidKemCiphertextLength(
                self.kem_ciphertext.len(),
            ));
        }

        bincode::serialize(self)
            .map_err(|e| EncryptedFileError::Serialization(e.to_string()))
    }

    // Reconstruct an encrypted file structure from bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, EncryptedFileError> {
        let file: Self = bincode::deserialize(bytes)
            .map_err(|e| EncryptedFileError::Serialization(e.to_string()))?;

        if file.version != FORMAT_VERSION {
            return Err(EncryptedFileError::UnsupportedVersion(file.version));
        }

        if file.kem_ciphertext.len() != KEM_CIPHERTEXT_LENGTH {
            return Err(EncryptedFileError::InvalidKemCiphertextLength(
                file.kem_ciphertext.len(),
            ));
        }

        Ok(file)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encryption::EncryptedData;

    fn create_test_file() -> EncryptedFile {
        let encrypted_data = EncryptedData {
            nonce: [1u8; 12],
            ciphertext: vec![10, 20, 30, 40, 50, 60],
        };

        EncryptedFile::new(
            vec![5u8; 1088],
            [2u8; 32],
            encrypted_data,
        )
    }

    #[test]
    fn test_serialization_roundtrip() {
        let original = create_test_file();

        let bytes = original.to_bytes().unwrap();
        let restored = EncryptedFile::from_bytes(&bytes).unwrap();

        assert_eq!(restored.version, FORMAT_VERSION);
        assert_eq!(restored.kem_ciphertext, vec![5u8; 1088]);
        assert_eq!(restored.salt, [2u8; 32]);
        assert_eq!(restored.encrypted_data.nonce, [1u8; 12]);
        assert_eq!(
            restored.encrypted_data.ciphertext,
            vec![10, 20, 30, 40, 50, 60]
        );
    }

    #[test]
    fn test_invalid_kem_ciphertext_length() {
        let encrypted_data = EncryptedData {
            nonce: [1u8; 12],
            ciphertext: vec![10, 20, 30],
        };

        let file = EncryptedFile::new(
            vec![5u8; 100],
            [2u8; 32],
            encrypted_data,
        );

        assert!(matches!(
            file.to_bytes(),
            Err(EncryptedFileError::InvalidKemCiphertextLength(100))
        ));
    }

    #[test]
    fn test_corrupted_input() {
        let result = EncryptedFile::from_bytes(&[1, 2, 3]);

        assert!(result.is_err());
    }
}
