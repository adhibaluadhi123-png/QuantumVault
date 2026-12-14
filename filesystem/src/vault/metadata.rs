
use serde::{Deserialize, Serialize};

/// Current QuantumVault metadata format version.
pub const VAULT_VERSION: u32 = 1;

/// Argon2id configuration.
pub const ARGON2_MEMORY_COST: u32 = 19 * 1024;
pub const ARGON2_TIME_COST: u32 = 2;
pub const ARGON2_PARALLELISM: u32 = 1;

/// Vault metadata.
#[derive(Debug, Serialize, Deserialize, PartialEq)]
pub struct VaultMetadata {
    pub version: u32,
    pub salt: Vec<u8>,
    pub algorithm: String,
    pub memory_cost: u32,
    pub time_cost: u32,
    pub parallelism: u32,
}

impl VaultMetadata {
    pub fn new(salt: Vec<u8>) -> Self {
        Self {
            version: VAULT_VERSION,
            salt,
            algorithm: "Argon2id".to_string(),
            memory_cost: ARGON2_MEMORY_COST,
            time_cost: ARGON2_TIME_COST,
            parallelism: ARGON2_PARALLELISM,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_metadata_creation() {
        let salt = vec![1u8; 16];
        let metadata = VaultMetadata::new(salt.clone());

        assert_eq!(metadata.version, VAULT_VERSION);
        assert_eq!(metadata.salt, salt);
        assert_eq!(metadata.algorithm, "Argon2id");
        assert_eq!(metadata.memory_cost, 19 * 1024);
        assert_eq!(metadata.time_cost, 2);
        assert_eq!(metadata.parallelism, 1);
    }

    #[test]
    fn test_metadata_serialization() {
        let metadata = VaultMetadata::new(vec![5u8; 16]);

        let encoded = bincode::serialize(&metadata).unwrap();

        let decoded: VaultMetadata =
            bincode::deserialize(&encoded).unwrap();

        assert_eq!(metadata, decoded);
    }
}
