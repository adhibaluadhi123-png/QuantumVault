use crate::vault::file_storage::store_encrypted_file;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

const IN_PROGRESS: &[u8] = b"QV_TRANSACTION_IN_PROGRESS";
const COMMITTED: &[u8] = b"QV_TRANSACTION_COMMITTED";
const CREATE_IN_PROGRESS: &[u8] = b"QV_CREATE_IN_PROGRESS";
const CREATE_COMMITTED: &[u8] = b"QV_CREATE_COMMITTED";
const DELETE_IN_PROGRESS: &[u8] = b"QV_DELETE_IN_PROGRESS";
const DELETE_COMMITTED: &[u8] = b"QV_DELETE_COMMITTED";

#[derive(Debug)]
pub struct FileTransaction {
    data_path: PathBuf,
    metadata_path: PathBuf,
    journal_path: PathBuf,
    data_backup_path: PathBuf,
    metadata_backup_path: PathBuf,
    data_staging_path: PathBuf,
    metadata_staging_path: PathBuf,
}

impl FileTransaction {
    pub fn new(data_path: PathBuf, metadata_path: PathBuf) -> Self {
        Self {
            journal_path: data_path.with_extension("qv.journal"),
            data_backup_path: data_path.with_extension("qv.backup"),
            metadata_backup_path: metadata_path.with_extension("qvm.backup"),
            data_staging_path: data_path.with_extension("qv.staging"),
            metadata_staging_path: metadata_path.with_extension("qvm.staging"),
            data_path,
            metadata_path,
        }
    }

    fn sync_parent(path: &Path) -> io::Result<()> {
        let parent = path.parent().unwrap_or_else(|| Path::new("."));
        fs::File::open(parent)?.sync_all()
    }

    fn remove_if_exists(path: &Path) -> io::Result<()> {
        match fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error),
        }
    }

    fn write_journal(&self, state: &[u8]) -> io::Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&self.journal_path)?;

        file.write_all(state)?;
        file.sync_all()?;
        Self::sync_parent(&self.journal_path)
    }

    fn update_journal(&self, state: &[u8]) -> io::Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(&self.journal_path)?;

        file.write_all(state)?;
        file.sync_all()?;
        Self::sync_parent(&self.journal_path)
    }

    fn create_backups(&self) -> io::Result<()> {
        if self.data_backup_path.exists() || self.metadata_backup_path.exists() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "Transaction backup already exists",
            ));
        }

        let result = (|| {
            fs::copy(&self.data_path, &self.data_backup_path)?;
            fs::copy(&self.metadata_path, &self.metadata_backup_path)?;

            fs::File::open(&self.data_backup_path)?.sync_all()?;
            fs::File::open(&self.metadata_backup_path)?.sync_all()?;

            Self::sync_parent(&self.data_backup_path)?;
            Self::sync_parent(&self.metadata_backup_path)?;

            Ok(())
        })();

        if result.is_err() {
            let _ = Self::remove_if_exists(&self.data_backup_path);
            let _ = Self::remove_if_exists(&self.metadata_backup_path);
        }

        result
    }

    fn prepare_staging(
        &self,
        content: &[u8],
        metadata: &[u8],
        public_key: &[u8],
    ) -> io::Result<()> {
        Self::remove_if_exists(&self.data_staging_path)?;
        Self::remove_if_exists(&self.metadata_staging_path)?;

        store_encrypted_file(&self.data_staging_path, content, public_key)
            .map_err(|e| io::Error::other(format!("Data encryption failed: {e:?}")))?;

        if let Err(error) = store_encrypted_file(&self.metadata_staging_path, metadata, public_key)
        {
            let _ = Self::remove_if_exists(&self.data_staging_path);
            return Err(io::Error::other(format!(
                "Metadata encryption failed: {error:?}"
            )));
        }

        Self::sync_parent(&self.data_staging_path)?;
        Self::sync_parent(&self.metadata_staging_path)?;

        Ok(())
    }

    fn publish_staging(&self) -> io::Result<()> {
        fs::rename(&self.data_staging_path, &self.data_path)?;
        Self::sync_parent(&self.data_path)?;

        fs::rename(&self.metadata_staging_path, &self.metadata_path)?;
        Self::sync_parent(&self.metadata_path)?;

        Ok(())
    }

    fn cleanup(&self) -> io::Result<()> {
        Self::remove_if_exists(&self.data_staging_path)?;
        Self::remove_if_exists(&self.metadata_staging_path)?;
        Self::remove_if_exists(&self.data_backup_path)?;
        Self::remove_if_exists(&self.metadata_backup_path)?;

        Self::sync_parent(&self.data_path)?;
        Self::sync_parent(&self.metadata_path)?;

        // The journal is removed last.
        Self::remove_if_exists(&self.journal_path)?;
        Self::sync_parent(&self.journal_path)?;

        Ok(())
    }

    fn restore_backup(&self, backup: &Path, original: &Path) -> io::Result<()> {
        let temp = original.with_extension("qv.restore.tmp");

        Self::remove_if_exists(&temp)?;
        fs::copy(backup, &temp)?;
        fs::File::open(&temp)?.sync_all()?;
        fs::rename(&temp, original)?;
        Self::sync_parent(original)?;

        Ok(())
    }

    fn rollback_replacement(&self) -> io::Result<()> {
        if !self.data_backup_path.is_file() || !self.metadata_backup_path.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Cannot roll back: transaction backups are missing",
            ));
        }

        self.restore_backup(&self.data_backup_path, &self.data_path)?;
        self.restore_backup(&self.metadata_backup_path, &self.metadata_path)?;

        self.cleanup()
    }

    // Replace existing encrypted content and metadata together.
    pub fn commit(&self, content: &[u8], metadata: &[u8], public_key: &[u8]) -> io::Result<()> {
        if self.journal_path.exists()
            || self.data_backup_path.exists()
            || self.metadata_backup_path.exists()
        {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "An unfinished transaction requires recovery",
            ));
        }

        if !self.data_path.is_file() || !self.metadata_path.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "Both original files must exist before replacement",
            ));
        }

        self.prepare_staging(content, metadata, public_key)?;
        self.create_backups()?;

        // Once journal creation starts, never delete backups on error.
        if let Err(error) = self.write_journal(IN_PROGRESS) {
            if !self.journal_path.exists() {
                let _ = Self::remove_if_exists(&self.data_backup_path);
                let _ = Self::remove_if_exists(&self.metadata_backup_path);
                let _ = Self::remove_if_exists(&self.data_staging_path);
                let _ = Self::remove_if_exists(&self.metadata_staging_path);
            }
            return Err(error);
        }

        if let Err(error) = self.publish_staging() {
            self.rollback_replacement()?;
            return Err(error);
        }

        // If this fails, retain the journal and backups for recovery.
        self.update_journal(COMMITTED)?;

        self.cleanup()
    }

    // Create a new encrypted content/metadata pair.
    pub fn create(&self, content: &[u8], metadata: &[u8], public_key: &[u8]) -> io::Result<()> {
        if self.journal_path.exists()
            || self.data_path.exists()
            || self.metadata_path.exists()
            || self.data_staging_path.exists()
            || self.metadata_staging_path.exists()
        {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "File or unfinished creation already exists",
            ));
        }

        self.prepare_staging(content, metadata, public_key)?;

        if let Err(error) = self.write_journal(CREATE_IN_PROGRESS) {
            if !self.journal_path.exists() {
                let _ = Self::remove_if_exists(&self.data_staging_path);
                let _ = Self::remove_if_exists(&self.metadata_staging_path);
            }
            return Err(error);
        }

        if let Err(error) = self.publish_staging() {
            // Recovery removes any partially published new files.
            self.recover()?;
            return Err(error);
        }

        self.update_journal(CREATE_COMMITTED)?;
        self.cleanup()
    }

    // Delete both encrypted files as one recoverable operation.
    pub fn delete(&self) -> io::Result<()> {
        if self.journal_path.exists()
            || self.data_backup_path.exists()
            || self.metadata_backup_path.exists()
        {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "An unfinished transaction requires recovery",
            ));
        }

        if !self.data_path.is_file() || !self.metadata_path.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "Both encrypted files must exist before deletion",
            ));
        }

        self.create_backups()?;

        if let Err(error) = self.write_journal(DELETE_IN_PROGRESS) {
            if !self.journal_path.exists() {
                let _ = Self::remove_if_exists(&self.data_backup_path);
                let _ = Self::remove_if_exists(&self.metadata_backup_path);
            }
            return Err(error);
        }

        let result = (|| {
            fs::remove_file(&self.data_path)?;
            Self::sync_parent(&self.data_path)?;

            fs::remove_file(&self.metadata_path)?;
            Self::sync_parent(&self.metadata_path)?;

            Ok(())
        })();

        if let Err(error) = result {
            self.rollback_replacement()?;
            return Err(error);
        }

        self.update_journal(DELETE_COMMITTED)?;
        self.cleanup()
    }

    // Recover an interrupted operation during vault startup.
    pub fn recover(&self) -> io::Result<()> {
        if !self.journal_path.exists() {
            return Ok(());
        }

        let state = fs::read(&self.journal_path)?;

        match state.as_slice() {
            COMMITTED => {
                // Replacement was committed. Keep the new pair.
                self.cleanup()
            }

            CREATE_COMMITTED => {
                // Creation was committed. Keep the new pair.
                self.cleanup()
            }

            DELETE_COMMITTED => {
                // Deletion was committed. Ensure both files are absent.
                Self::remove_if_exists(&self.data_path)?;
                Self::remove_if_exists(&self.metadata_path)?;
                self.cleanup()
            }

            CREATE_IN_PROGRESS => {
                // Creation did not commit. Remove any partial new files.
                Self::remove_if_exists(&self.data_path)?;
                Self::remove_if_exists(&self.metadata_path)?;
                self.cleanup()
            }

            DELETE_IN_PROGRESS | IN_PROGRESS | _ => {
                // Unknown or incomplete journal states are rolled back.
                self.rollback_replacement()
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::safe::mlkem768_keypair;
    use crate::vault::file_storage::{load_encrypted_file, store_encrypted_file};
    use std::time::{SystemTime, UNIX_EPOCH};

    fn test_directory() -> PathBuf {
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();

        let path = std::env::temp_dir().join(format!(
            "quantumvault_transaction_{}_{}",
            std::process::id(),
            timestamp
        ));

        fs::create_dir_all(&path).unwrap();
        path
    }

    fn create_original_files(data: &Path, metadata: &Path, public_key: &[u8]) {
        store_encrypted_file(data, b"original content", public_key).unwrap();
        store_encrypted_file(metadata, b"original metadata", public_key).unwrap();
    }

    #[test]
    fn test_transactional_create() {
        let dir = test_directory();
        let data = dir.join("new.qv");
        let metadata = dir.join("new.qvm");
        let keys = mlkem768_keypair().unwrap();

        let transaction = FileTransaction::new(data.clone(), metadata.clone());

        transaction
            .create(b"new content", b"new metadata", &keys.public_key)
            .unwrap();

        let content = load_encrypted_file(&data, &keys.secret_key).unwrap();
        let meta = load_encrypted_file(&metadata, &keys.secret_key).unwrap();

        assert_eq!(content.as_slice(), b"new content");
        assert_eq!(meta.as_slice(), b"new metadata");
        assert!(!transaction.journal_path.exists());

        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn test_transactional_commit() {
        let dir = test_directory();
        let data = dir.join("document.qv");
        let metadata = dir.join("document.qvm");
        let keys = mlkem768_keypair().unwrap();

        create_original_files(&data, &metadata, &keys.public_key);

        let transaction = FileTransaction::new(data.clone(), metadata.clone());

        transaction
            .commit(b"updated content", b"updated metadata", &keys.public_key)
            .unwrap();

        let content = load_encrypted_file(&data, &keys.secret_key).unwrap();
        let meta = load_encrypted_file(&metadata, &keys.secret_key).unwrap();

        assert_eq!(content.as_slice(), b"updated content");
        assert_eq!(meta.as_slice(), b"updated metadata");
        assert!(!transaction.data_backup_path.exists());
        assert!(!transaction.metadata_backup_path.exists());
        assert!(!transaction.journal_path.exists());

        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn test_transactional_delete() {
        let dir = test_directory();
        let data = dir.join("document.qv");
        let metadata = dir.join("document.qvm");
        let keys = mlkem768_keypair().unwrap();

        create_original_files(&data, &metadata, &keys.public_key);

        let transaction = FileTransaction::new(data.clone(), metadata.clone());

        transaction.delete().unwrap();

        assert!(!data.exists());
        assert!(!metadata.exists());
        assert!(!transaction.journal_path.exists());

        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn test_recover_interrupted_creation() {
        let dir = test_directory();
        let data = dir.join("document.qv");
        let metadata = dir.join("document.qvm");
        let keys = mlkem768_keypair().unwrap();

        let transaction = FileTransaction::new(data.clone(), metadata.clone());

        transaction
            .prepare_staging(b"new content", b"new metadata", &keys.public_key)
            .unwrap();

        transaction.write_journal(CREATE_IN_PROGRESS).unwrap();

        // Simulate a crash after publishing only the data file.
        fs::rename(&transaction.data_staging_path, &data).unwrap();

        transaction.recover().unwrap();

        assert!(!data.exists());
        assert!(!metadata.exists());
        assert!(!transaction.journal_path.exists());

        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn test_recover_interrupted_replacement() {
        let dir = test_directory();
        let data = dir.join("document.qv");
        let metadata = dir.join("document.qvm");
        let keys = mlkem768_keypair().unwrap();

        create_original_files(&data, &metadata, &keys.public_key);

        let transaction = FileTransaction::new(data.clone(), metadata.clone());

        transaction
            .prepare_staging(b"updated content", b"updated metadata", &keys.public_key)
            .unwrap();

        transaction.create_backups().unwrap();
        transaction.write_journal(IN_PROGRESS).unwrap();

        // Simulate a crash after replacing only the data file.
        fs::rename(&transaction.data_staging_path, &data).unwrap();

        transaction.recover().unwrap();

        let content = load_encrypted_file(&data, &keys.secret_key).unwrap();
        let meta = load_encrypted_file(&metadata, &keys.secret_key).unwrap();

        assert_eq!(content.as_slice(), b"original content");
        assert_eq!(meta.as_slice(), b"original metadata");

        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn test_recover_interrupted_deletion() {
        let dir = test_directory();
        let data = dir.join("document.qv");
        let metadata = dir.join("document.qvm");
        let keys = mlkem768_keypair().unwrap();

        create_original_files(&data, &metadata, &keys.public_key);

        let transaction = FileTransaction::new(data.clone(), metadata.clone());

        transaction.create_backups().unwrap();
        transaction.write_journal(DELETE_IN_PROGRESS).unwrap();

        // Simulate a crash after deleting only the data file.
        fs::remove_file(&data).unwrap();

        transaction.recover().unwrap();

        let content = load_encrypted_file(&data, &keys.secret_key).unwrap();
        let meta = load_encrypted_file(&metadata, &keys.secret_key).unwrap();

        assert_eq!(content.as_slice(), b"original content");
        assert_eq!(meta.as_slice(), b"original metadata");

        fs::remove_dir_all(dir).unwrap();
    }
}
