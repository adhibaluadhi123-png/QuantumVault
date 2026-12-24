mod cli;
mod file_metadata;
use file_metadata::{FileMetadata, load_file_metadata, serialize_file_metadata};

use filesystem::safe::SecretBytes;
use filesystem::vault::file_storage::load_encrypted_file;

use fuser::{
    Config, Errno, FileAttr, FileHandle, FileType, Filesystem, FopenFlags, Generation, INodeNo,
    LockOwner, MountOption, OpenFlags, ReplyAttr, ReplyCreate, ReplyData, ReplyDirectory,
    ReplyEmpty, ReplyEntry, ReplyOpen, ReplyWrite, Request, TimeOrNow, WriteFlags,
};
use std::path::PathBuf;

use filesystem::vault::file_transaction::FileTransaction;
use filesystem::vault::initialization::derive_master_key;
use filesystem::vault::initialization::initialize_vault;
use filesystem::vault::key_storage::load_vault_keys;
use filesystem::vault::key_storage::store_vault_keys;
use filesystem::vault::metadata::VaultMetadata;
use std::collections::HashMap;
use std::ffi::OsStr;
use std::sync::Mutex;
use std::time::{Duration, SystemTime};

const TTL: Duration = Duration::from_secs(1);
const ROOT_INODE: INodeNo = INodeNo::ROOT;
const HELLO_INODE: INodeNo = INodeNo(2);

struct FileEntry {
    inode: INodeNo,
    content: Vec<u8>,
    permissions: u16,
    atime: SystemTime,
    mtime: SystemTime,
    ctime: SystemTime,
}

struct FileSystemState {
    files: HashMap<String, FileEntry>,
    next_inode: u64,
}

struct QuantumVaultFS {
    state: Mutex<FileSystemState>,
    data_dir: PathBuf,
    metadata_dir: PathBuf,
    public_key: Vec<u8>,
    private_key: SecretBytes,
}

impl QuantumVaultFS {
    fn new(
        vault_path: PathBuf,
        public_key: Vec<u8>,
        private_key: SecretBytes,
    ) -> Result<Self, String> {
        let data_dir = vault_path.join("data");
        let metadata_dir = vault_path.join("metadata");

        // Create the encrypted storage directory if necessary.
        std::fs::create_dir_all(&data_dir)
            .map_err(|e| format!("Failed to create data directory: {e}"))?;

        // Ensure the metadata directory exists.
        std::fs::create_dir_all(&metadata_dir)
            .map_err(|e| format!("Failed to create metadata directory: {e}"))?;

        // Recover transactions by discovering journal files.
        // This also finds transactions whose original .qv file is missing.
        let entries = std::fs::read_dir(&data_dir)
            .map_err(|e| format!("Failed to scan directory for recovery: {e}"))?;

        for entry in entries {
            let entry = entry.map_err(|e| format!("Failed to read recovery entry: {e}"))?;

            let journal_path = entry.path();

            let Some(filename) = journal_path.file_name().and_then(|name| name.to_str()) else {
                continue;
            };

            let Some(data_filename) = filename.strip_suffix(".journal") else {
                continue;
            };

            let Some(name) = data_filename.strip_suffix(".qv") else {
                continue;
            };

            let data_path = data_dir.join(data_filename);
            let metadata_path = metadata_dir.join(format!("{name}.qvm"));

            let transaction = FileTransaction::new(data_path, metadata_path);

            transaction
                .recover()
                .map_err(|e| format!("Failed to recover transaction for {name}: {e}"))?;
        }

        // Create the demonstration file and its metadata atomically on first use.
        let hello_path = data_dir.join("hello.txt.qv");
        let hello_metadata_path = metadata_dir.join("hello.txt.qvm");

        if !hello_path.exists() && !hello_metadata_path.exists() {
            let metadata = FileMetadata::new(0o644);
            let metadata_payload = serialize_file_metadata(&metadata)?;
            FileTransaction::new(hello_path, hello_metadata_path)
                .create(
                    b"Hello from QuantumVault!\n",
                    &metadata_payload,
                    &public_key,
                )
                .map_err(|e| format!("Failed to create hello.txt transaction: {e}"))?;
        } else if hello_path.exists() != hello_metadata_path.exists() {
            return Err("hello.txt data and metadata are inconsistent".to_string());
        }

        // Collect encrypted files from the data directory.
        let mut entries = std::fs::read_dir(&data_dir)
            .map_err(|e| format!("Failed to scan data directory: {e}"))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("Failed to read directory entry: {e}"))?;

        // Sort filenames for consistent inode assignment.
        entries.sort_by_key(|entry| entry.file_name());

        let mut files = HashMap::new();
        let mut next_inode = 3u64;

        for entry in entries {
            // Ignore directories and symbolic links.
            let file_type = entry
                .file_type()
                .map_err(|e| format!("Failed to inspect file: {e}"))?;

            if !file_type.is_file() {
                continue;
            }

            let path = entry.path();

            // Only process .qv encrypted files.
            if path.extension().and_then(|ext| ext.to_str()) != Some("qv") {
                continue;
            }

            let Some(name) = path.file_stem().and_then(|stem| stem.to_str()) else {
                continue;
            };

            // Accept only safe filenames.
            if name.is_empty()
                || name == "."
                || name == ".."
                || name.contains('/')
                || name.contains('\\')
                || name.contains('\0')
            {
                continue;
            }

            // Decrypt the file using the recovered private key.
            let decrypted = load_encrypted_file(&path, &private_key)
                .map_err(|e| format!("Failed to decrypt {name}: {e:?}"))?;

            let inode = if name == "hello.txt" {
                HELLO_INODE
            } else {
                let inode = INodeNo(next_inode);
                next_inode = next_inode
                    .checked_add(1)
                    .ok_or_else(|| "Inode number overflow".to_string())?;
                inode
            };

            // Load encrypted metadata from the sidecar file.
            let metadata_path = metadata_dir.join(format!("{name}.qvm"));

            // Existing encrypted files must have corresponding metadata.
            if !metadata_path.is_file() {
                return Err(format!(
                    "Missing metadata for existing encrypted file: {name}"
                ));
            }

            // Decrypt and validate the metadata.
            // Corrupted metadata must cause initialization to fail.
            let metadata = load_file_metadata(&metadata_path, &private_key)
                .map_err(|e| format!("Failed to load metadata for {name}: {e}"))?;

            // Reconstruct the file entry.
            let file = FileEntry {
                inode,
                content: decrypted.as_slice().to_vec(),
                permissions: metadata.permissions,
                atime: metadata.atime(),
                mtime: metadata.mtime(),
                ctime: metadata.ctime(),
            };

            files.insert(name.to_string(), file);
        }

        Ok(Self {
            state: Mutex::new(FileSystemState { files, next_inode }),
            data_dir,
            metadata_dir,
            public_key,
            private_key,
        })
    }
}

impl Filesystem for QuantumVaultFS {
    // Find an existing file.
    fn lookup(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEntry) {
        if parent != ROOT_INODE {
            reply.error(Errno::ENOENT);
            return;
        }

        let Some(name) = name.to_str() else {
            reply.error(Errno::ENOENT);
            return;
        };

        let state = self.state.lock().unwrap();

        if let Some(file) = state.files.get(name) {
            let attr = file_attr(file);

            reply.entry(&TTL, &attr, Generation(0));
        } else {
            reply.error(Errno::ENOENT);
        }
    }

    // Retrieve file or directory attributes.
    fn getattr(&self, _req: &Request, ino: INodeNo, _fh: Option<FileHandle>, reply: ReplyAttr) {
        if ino == ROOT_INODE {
            reply.attr(&TTL, &root_attr());
            return;
        }

        let state = self.state.lock().unwrap();

        if let Some(file) = state.files.values().find(|f| f.inode == ino) {
            let attr = file_attr(file);
            reply.attr(&TTL, &attr);
        } else {
            reply.error(Errno::ENOENT);
        }
    }

    // List directory contents.
    fn readdir(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: FileHandle,
        offset: u64,
        mut reply: ReplyDirectory,
    ) {
        if ino != ROOT_INODE {
            reply.error(Errno::ENOENT);
            return;
        }

        let state = self.state.lock().unwrap();

        let mut entries = vec![
            (ROOT_INODE, FileType::Directory, ".".to_string()),
            (ROOT_INODE, FileType::Directory, "..".to_string()),
        ];

        for (name, file) in &state.files {
            entries.push((file.inode, FileType::RegularFile, name.clone()));
        }

        entries[2..].sort_by(|a, b| a.2.cmp(&b.2));

        for (index, (inode, kind, name)) in entries.iter().enumerate().skip(offset as usize) {
            if reply.add(*inode, (index + 1) as u64, *kind, name) {
                break;
            }
        }

        reply.ok();
    }

    // Change file attributes, size and timestamps.

    fn setattr(
        &self,
        _req: &Request,
        ino: INodeNo,
        mode: Option<u32>,
        _uid: Option<u32>,
        _gid: Option<u32>,
        size: Option<u64>,
        atime: Option<TimeOrNow>,
        mtime: Option<TimeOrNow>,
        _ctime: Option<SystemTime>,
        _fh: Option<FileHandle>,
        _crtime: Option<SystemTime>,
        _chgtime: Option<SystemTime>,
        _bkuptime: Option<SystemTime>,
        _flags: Option<fuser::BsdFileFlags>,
        reply: ReplyAttr,
    ) {
        let mut state = self.state.lock().unwrap();
        let Some((name, file)) = state.files.iter_mut().find(|(_, file)| file.inode == ino) else {
            reply.error(Errno::ENOENT);
            return;
        };

        let mut updated_content = file.content.clone();
        if let Some(new_size) = size {
            let Ok(new_size) = usize::try_from(new_size) else {
                reply.error(Errno::EFBIG);
                return;
            };
            updated_content.resize(new_size, 0);
        }

        let mut updated_permissions = file.permissions;
        if let Some(new_mode) = mode {
            updated_permissions = (new_mode & 0o777) as u16;
        }
        let updated_atime = atime
            .map(|time| match time {
                TimeOrNow::Now => SystemTime::now(),
                TimeOrNow::SpecificTime(time) => time,
            })
            .unwrap_or(file.atime);
        let updated_mtime = mtime
            .map(|time| match time {
                TimeOrNow::Now => SystemTime::now(),
                TimeOrNow::SpecificTime(time) => time,
            })
            .unwrap_or(file.mtime);
        let updated_ctime = SystemTime::now();

        let metadata_path = self.metadata_dir.join(format!("{name}.qvm"));
        let mut metadata = match load_file_metadata(&metadata_path, &self.private_key) {
            Ok(metadata) => metadata,
            Err(error) => {
                eprintln!("Failed to load file metadata: {error}");
                reply.error(Errno::EIO);
                return;
            }
        };
        metadata.permissions = updated_permissions;
        metadata.set_atime(updated_atime);
        metadata.set_mtime(updated_mtime);
        metadata.set_ctime(updated_ctime);
        let metadata_payload = match serialize_file_metadata(&metadata) {
            Ok(payload) => payload,
            Err(error) => {
                eprintln!("Failed to serialize file metadata: {error}");
                reply.error(Errno::EIO);
                return;
            }
        };

        let data_path = self.data_dir.join(format!("{name}.qv"));
        let transaction = FileTransaction::new(data_path, metadata_path);
        if let Err(error) =
            transaction.commit(&updated_content, &metadata_payload, &self.public_key)
        {
            eprintln!("setattr transaction failed: {error}");
            reply.error(Errno::EIO);
            return;
        }

        file.content = updated_content;
        file.permissions = updated_permissions;
        file.atime = updated_atime;
        file.mtime = updated_mtime;
        file.ctime = updated_ctime;
        reply.attr(&TTL, &file_attr(file));
    }

    fn create(
        &self,
        _req: &Request,
        parent: INodeNo,
        name: &OsStr,
        mode: u32,
        umask: u32,
        _flags: i32,
        reply: ReplyCreate,
    ) {
        if parent != ROOT_INODE {
            reply.error(Errno::ENOENT);
            return;
        }
        let Some(name) = name.to_str() else {
            reply.error(Errno::EINVAL);
            return;
        };
        if name.is_empty()
            || name == "."
            || name == ".."
            || name.contains('/')
            || name.contains('\\')
            || name.contains('\0')
        {
            reply.error(Errno::EINVAL);
            return;
        }

        let mut state = self.state.lock().unwrap();
        if state.files.contains_key(name) {
            reply.error(Errno::EEXIST);
            return;
        }
        let Some(next_inode) = state.next_inode.checked_add(1) else {
            reply.error(Errno::ENOSPC);
            return;
        };
        let data_path = self.data_dir.join(format!("{name}.qv"));
        let metadata_path = self.metadata_dir.join(format!("{name}.qvm"));
        if data_path.exists() || metadata_path.exists() {
            reply.error(Errno::EEXIST);
            return;
        }

        let permissions = (mode & !umask & 0o777) as u16;
        let metadata = FileMetadata::new(permissions);
        let metadata_payload = match serialize_file_metadata(&metadata) {
            Ok(payload) => payload,
            Err(error) => {
                eprintln!("Failed to serialize new file metadata: {error}");
                reply.error(Errno::EIO);
                return;
            }
        };
        let transaction = FileTransaction::new(data_path, metadata_path);
        if let Err(error) = transaction.create(&[], &metadata_payload, &self.public_key) {
            eprintln!("File creation transaction failed: {error}");
            reply.error(if error.kind() == std::io::ErrorKind::AlreadyExists {
                Errno::EEXIST
            } else {
                Errno::EIO
            });
            return;
        }

        let inode = INodeNo(state.next_inode);
        state.next_inode = next_inode;
        let file = FileEntry {
            inode,
            content: Vec::new(),
            permissions,
            atime: metadata.atime(),
            mtime: metadata.mtime(),
            ctime: metadata.ctime(),
        };
        let attr = file_attr(&file);
        state.files.insert(name.to_string(), file);
        reply.created(
            &TTL,
            &attr,
            Generation(0),
            FileHandle(0),
            FopenFlags::empty(),
        );
    }

    // Open an existing file.
    fn open(&self, _req: &Request, ino: INodeNo, _flags: OpenFlags, reply: ReplyOpen) {
        let state = self.state.lock().unwrap();

        if state.files.values().any(|file| file.inode == ino) {
            reply.opened(FileHandle(0), FopenFlags::empty());
        } else {
            reply.error(Errno::ENOENT);
        }
    }

    // Read and decrypt file contents.
    fn read(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: FileHandle,
        offset: u64,
        size: u32,
        _flags: OpenFlags,
        _lock_owner: Option<LockOwner>,
        reply: ReplyData,
    ) {
        let name = {
            let state = self.state.lock().unwrap();
            let Some((name, _)) = state.files.iter().find(|(_, file)| file.inode == ino) else {
                reply.error(Errno::ENOENT);
                return;
            };
            name.clone()
        };

        let data_path = self.data_dir.join(format!("{name}.qv"));
        let plaintext = match load_encrypted_file(&data_path, &self.private_key) {
            Ok(data) => data,
            Err(error) => {
                eprintln!("Failed to decrypt file: {error:?}");
                reply.error(Errno::EIO);
                return;
            }
        };
        let contents = plaintext.as_slice();
        let Ok(start) = usize::try_from(offset) else {
            reply.data(&[]);
            return;
        };
        if start >= contents.len() {
            reply.data(&[]);
            return;
        }
        let end = start.saturating_add(size as usize).min(contents.len());
        let response = contents[start..end].to_vec();

        // atime is maintained in memory; avoid a costly PQC re-encryption on every read.
        if let Some(file) = self.state.lock().unwrap().files.get_mut(&name) {
            file.atime = SystemTime::now();
        }
        reply.data(&response);
    }

    fn write(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: FileHandle,
        offset: u64,
        data: &[u8],
        _write_flags: WriteFlags,
        _flags: OpenFlags,
        _lock_owner: Option<LockOwner>,
        reply: ReplyWrite,
    ) {
        let mut state = self.state.lock().unwrap();
        let Some((name, file)) = state.files.iter_mut().find(|(_, file)| file.inode == ino) else {
            reply.error(Errno::ENOENT);
            return;
        };
        let Ok(start) = usize::try_from(offset) else {
            reply.error(Errno::EFBIG);
            return;
        };
        let Some(end) = start.checked_add(data.len()) else {
            reply.error(Errno::EFBIG);
            return;
        };
        let mut updated_content = file.content.clone();
        if end > updated_content.len() {
            updated_content.resize(end, 0);
        }
        updated_content[start..end].copy_from_slice(data);

        let metadata_path = self.metadata_dir.join(format!("{name}.qvm"));
        let mut metadata = match load_file_metadata(&metadata_path, &self.private_key) {
            Ok(metadata) => metadata,
            Err(error) => {
                eprintln!("Failed to load file metadata: {error}");
                reply.error(Errno::EIO);
                return;
            }
        };
        let now = SystemTime::now();
        metadata.set_mtime(now);
        metadata.set_ctime(now);
        let metadata_payload = match serialize_file_metadata(&metadata) {
            Ok(payload) => payload,
            Err(error) => {
                eprintln!("Failed to serialize file metadata: {error}");
                reply.error(Errno::EIO);
                return;
            }
        };
        let data_path = self.data_dir.join(format!("{name}.qv"));
        let transaction = FileTransaction::new(data_path, metadata_path);
        if let Err(error) =
            transaction.commit(&updated_content, &metadata_payload, &self.public_key)
        {
            eprintln!("Write transaction failed: {error}");
            reply.error(Errno::EIO);
            return;
        }

        file.content = updated_content;
        file.mtime = now;
        file.ctime = now;
        reply.written(data.len() as u32);
    }
    // Delete a file from the virtual filesystem.
    fn unlink(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        if parent != ROOT_INODE {
            reply.error(Errno::ENOENT);
            return;
        }
        let Some(name) = name.to_str() else {
            reply.error(Errno::EINVAL);
            return;
        };
        if name.is_empty()
            || name == "."
            || name == ".."
            || name.contains('/')
            || name.contains('\\')
            || name.contains('\0')
        {
            reply.error(Errno::EINVAL);
            return;
        }
        if name == "hello.txt" {
            reply.error(Errno::EPERM);
            return;
        }

        let mut state = self.state.lock().unwrap();
        if !state.files.contains_key(name) {
            reply.error(Errno::ENOENT);
            return;
        }
        let data_path = self.data_dir.join(format!("{name}.qv"));
        let metadata_path = self.metadata_dir.join(format!("{name}.qvm"));
        let transaction = FileTransaction::new(data_path, metadata_path);
        if let Err(error) = transaction.delete() {
            eprintln!("File deletion transaction failed: {error}");
            reply.error(Errno::EIO);
            return;
        }
        state.files.remove(name);
        println!("Deleted encrypted file: {name}");
        reply.ok();
    }
}

// Attributes for the root directory.
fn root_attr() -> FileAttr {
    let now = SystemTime::now();

    FileAttr {
        ino: ROOT_INODE,
        size: 0,
        blocks: 0,
        atime: now,
        mtime: now,
        ctime: now,
        crtime: now,
        kind: FileType::Directory,
        perm: 0o755,
        nlink: 2,
        uid: unsafe { libc::getuid() },
        gid: unsafe { libc::getgid() },
        rdev: 0,
        blksize: 512,
        flags: 0,
    }
}

// Attributes for regular files.
fn file_attr(file: &FileEntry) -> FileAttr {
    let size = file.content.len() as u64;

    FileAttr {
        ino: file.inode,
        size,
        blocks: (size + 511) / 512,
        atime: file.atime,
        mtime: file.mtime,
        ctime: file.ctime,
        crtime: file.ctime,
        kind: FileType::RegularFile,
        perm: file.permissions,
        nlink: 1,
        uid: unsafe { libc::getuid() },
        gid: unsafe { libc::getgid() },
        rdev: 0,
        blksize: 512,
        flags: 0,
    }
}

fn main() {
    if let Err(error) = run() {
        eprintln!("{error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    use cli::VaultCommand;

    let command = cli::parse_arguments()?;

    match command {
        VaultCommand::Init { vault_path } => {
            let path = std::path::Path::new(&vault_path);

            if path.exists() {
                return Err("Vault already exists.".to_string());
            }

            let password = cli::prompt_master_password()?;

            if password.is_empty() {
                return Err("Password cannot be empty.".to_string());
            }

            let master_key = initialize_vault(path, password.as_bytes())
                .map_err(|e| format!("Vault initialization failed: {e}"))?;

            // Password is zeroized when it leaves this scope.
            drop(password);

            store_vault_keys(path, master_key.as_slice())
                .map_err(|e| format!("Vault key storage failed: {e}"))?;

            println!("QuantumVault initialized successfully!");
            println!("Vault location: {}", vault_path);
        }

        VaultCommand::Mount {
            vault_path,
            mount_point,
        } => {
            let path = std::path::Path::new(&vault_path);

            cli::validate_vault_path(&vault_path)
                .map_err(|e| format!("Vault validation failed: {e}"))?;

            let mount_path = std::path::Path::new(&mount_point);

            if !mount_path.is_dir() {
                return Err("Mount point must be an existing directory.".to_string());
            }

            let metadata_bytes = std::fs::read(path.join("metadata.bin"))
                .map_err(|e| format!("Could not read vault metadata: {e}"))?;

            let metadata: VaultMetadata = bincode::deserialize(&metadata_bytes)
                .map_err(|e| format!("Invalid vault metadata: {e}"))?;

            if metadata.version != 1 || metadata.salt.len() != 16 {
                return Err("Unsupported or invalid vault metadata.".to_string());
            }

            let password = cli::prompt_master_password()?;

            if password.is_empty() {
                return Err("Password cannot be empty.".to_string());
            }

            let master_key = derive_master_key(password.as_bytes(), &metadata.salt)
                .map_err(|e| format!("Key derivation failed: {e}"))?;

            drop(password);

            let (public_key, private_key) = load_vault_keys(path, master_key.as_slice())
                .map_err(|e| format!("Vault unlocking failed: {e}"))?;

            println!("Vault unlocked successfully!");
            println!("Recovered public key length: {} bytes", public_key.len());

            println!("Starting QuantumVault filesystem...");
            println!("Vault: {}", vault_path);
            println!("Mount point: {}", mount_point);

            let mut config = Config::default();

            config
                .mount_options
                .push(MountOption::FSName("QuantumVault".to_string()));

            let filesystem = QuantumVaultFS::new(path.to_path_buf(), public_key, private_key)
                .map_err(|e| format!("Vault initialization failed: {e}"))?;

            fuser::mount(filesystem, mount_path, &config)
                .map_err(|e| format!("Mount failed: {e}"))?;
        }

        VaultCommand::Umount { mount_point } => {
            cli::unmount_filesystem(&mount_point).map_err(|e| format!("Unmount failed: {e}"))?;

            println!("QuantumVault unmounted successfully!");
        }
    }

    Ok(())
}
