use serde::{Deserialize, Serialize};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use filesystem::safe::SecretBytes;
use filesystem::vault::file_storage::load_encrypted_file;

const METADATA_VERSION: u8 = 1;
const METADATA_MAGIC: &[u8] = b"QV-META-01";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileMetadata {
    pub permissions: u16,
    pub atime_ns: u64,
    pub mtime_ns: u64,
    pub ctime_ns: u64,
}

impl FileMetadata {
    pub fn new(permissions: u16) -> Self {
        let now = SystemTime::now();

        Self {
            permissions: permissions & 0o777,
            atime_ns: system_time_to_ns(now),
            mtime_ns: system_time_to_ns(now),
            ctime_ns: system_time_to_ns(now),
        }
    }

    pub fn atime(&self) -> SystemTime {
        ns_to_system_time(self.atime_ns)
    }

    pub fn mtime(&self) -> SystemTime {
        ns_to_system_time(self.mtime_ns)
    }

    pub fn ctime(&self) -> SystemTime {
        ns_to_system_time(self.ctime_ns)
    }

    pub fn set_atime(&mut self, time: SystemTime) {
        self.atime_ns = system_time_to_ns(time);
    }

    pub fn set_mtime(&mut self, time: SystemTime) {
        self.mtime_ns = system_time_to_ns(time);
    }

    pub fn set_ctime(&mut self, time: SystemTime) {
        self.ctime_ns = system_time_to_ns(time);
    }
}

fn system_time_to_ns(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_nanos()
        .min(u64::MAX as u128) as u64
}

fn ns_to_system_time(value: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_nanos(value)
}

pub fn serialize_file_metadata(metadata: &FileMetadata) -> Result<Vec<u8>, String> {
    let serialized =
        bincode::serialize(metadata).map_err(|e| format!("Metadata serialization failed: {e}"))?;

    let mut payload = Vec::with_capacity(METADATA_MAGIC.len() + 1 + serialized.len());

    payload.extend_from_slice(METADATA_MAGIC);
    payload.push(METADATA_VERSION);
    payload.extend_from_slice(&serialized);

    Ok(payload)
}

pub fn load_file_metadata(
    path: &std::path::Path,
    private_key: &SecretBytes,
) -> Result<FileMetadata, String> {
    let decrypted = load_encrypted_file(path, private_key)
        .map_err(|e| format!("Metadata decryption failed: {e:?}"))?;

    let bytes = decrypted.as_slice();
    let header_length = METADATA_MAGIC.len() + 1;

    if bytes.len() < header_length || &bytes[..METADATA_MAGIC.len()] != METADATA_MAGIC {
        return Err("Invalid metadata header".to_string());
    }

    if bytes[METADATA_MAGIC.len()] != METADATA_VERSION {
        return Err("Unsupported metadata version".to_string());
    }

    let metadata: FileMetadata = bincode::deserialize(&bytes[header_length..])
        .map_err(|e| format!("Metadata deserialization failed: {e}"))?;

    if metadata.permissions & !0o777 != 0 {
        return Err("Invalid metadata permissions".to_string());
    }

    Ok(metadata)
}
