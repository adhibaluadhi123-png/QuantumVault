mod cli;
use filesystem::safe::SecretBytes;
use filesystem::vault::file_storage::{
    store_encrypted_file,
    load_encrypted_file,
};

use std::path::PathBuf;
use fuser::{
    Config, Errno, FileAttr, FileHandle, FileType, Filesystem,
    FopenFlags, Generation, INodeNo, LockOwner, MountOption,
    OpenFlags, ReplyAttr, ReplyCreate, ReplyData, ReplyDirectory,
    ReplyEntry, ReplyOpen, ReplyWrite, Request, TimeOrNow, WriteFlags,
};

use filesystem::vault::metadata::VaultMetadata;
use filesystem::vault::initialization::derive_master_key;
use filesystem::vault::key_storage::load_vault_keys;
use filesystem::vault::initialization::initialize_vault;
use filesystem::vault::key_storage::store_vault_keys;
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

        // Create the encrypted storage directory if necessary.
        std::fs::create_dir_all(&data_dir)
            .map_err(|e| format!("Failed to create data directory: {e}"))?;

        // Create hello.txt only if it does not already exist.
        let hello_path = data_dir.join("hello.txt.qv");

        if !hello_path.exists() {
            store_encrypted_file(
                &hello_path,
                b"Hello from QuantumVault!\n",
                &public_key,
            )
            .map_err(|e| format!("Failed to encrypt hello.txt: {e:?}"))?;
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

        let now = SystemTime::now();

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

            let Some(name) = path
                .file_stem()
                .and_then(|stem| stem.to_str())
            else {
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
            let decrypted = load_encrypted_file(
                &path,
                &private_key,
            )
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

            let file = FileEntry {
                inode,
                content: decrypted.as_slice().to_vec(),
                permissions: if name == "hello.txt" { 0o444 } else { 0o600 },
                atime: now,
                mtime: now,
                ctime: now,
            };

            files.insert(name.to_string(), file);
        }

        Ok(Self {
            state: Mutex::new(FileSystemState {
                files,
                next_inode,
            }),
            data_dir,
            public_key,
            private_key,
        })
    }
}


impl Filesystem for QuantumVaultFS {

    // Find an existing file.
    fn lookup(
        &self,
        _req: &Request,
        parent: INodeNo,
        name: &OsStr,
        reply: ReplyEntry,
    ) {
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
    fn getattr(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: Option<FileHandle>,
        reply: ReplyAttr,
    ) {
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
            entries.push((
                file.inode,
                FileType::RegularFile,
                name.clone(),
            ));
        }

        entries[2..].sort_by(|a, b| a.2.cmp(&b.2));

        for (index, (inode, kind, name)) in
            entries.iter().enumerate().skip(offset as usize)
        {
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

        let Some(file) = state.files.values_mut().find(|f| f.inode == ino) else {
            reply.error(Errno::ENOENT);
            return;
        };

        // Update file permissions.
        if let Some(new_mode) = mode {
            file.permissions = (new_mode & 0o777) as u16;
        }

        // Resize or truncate file contents.
        if let Some(new_size) = size {
            let Ok(new_size) = usize::try_from(new_size) else {
                reply.error(Errno::EFBIG);
                return;
            };

            file.content.resize(new_size, 0);
        }

        // Update access timestamp.
        if let Some(time) = atime {
            file.atime = match time {
                TimeOrNow::Now => SystemTime::now(),
                TimeOrNow::SpecificTime(t) => t,
            };
        }

        // Update modification timestamp.
        if let Some(time) = mtime {
            file.mtime = match time {
                TimeOrNow::Now => SystemTime::now(),
                TimeOrNow::SpecificTime(t) => t,
            };
        }

        file.ctime = SystemTime::now();

        let attr = file_attr(file);

        reply.attr(&TTL, &attr);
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

    // Accept only simple filenames in the root directory.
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

    // Build the encrypted storage path.
    let storage_path = self.data_dir.join(format!("{name}.qv"));

    // Do not overwrite an existing encrypted file.
    if storage_path.exists() {
        reply.error(Errno::EEXIST);
        return;
    }

    // Encrypt and save an empty file before registering it in FUSE.
    if let Err(error) = store_encrypted_file(
        &storage_path,
        &[],
        &self.public_key,
    ) {
        eprintln!("Failed to create encrypted file: {error:?}");
        reply.error(Errno::EIO);
        return;
    }

    let inode = INodeNo(state.next_inode);
    state.next_inode += 1;

    let permissions = (mode & !umask & 0o777) as u16;
    let now = SystemTime::now();

    let file = FileEntry {
        inode,
        content: Vec::new(),
        permissions,
        atime: now,
        mtime: now,
        ctime: now,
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
    fn open(
        &self,
        _req: &Request,
        ino: INodeNo,
        _flags: OpenFlags,
        reply: ReplyOpen,
    ) {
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
        // Find the filename and update its access time.
        let name = {
            let mut state = self.state.lock().unwrap();

            let Some((name, file)) = state
                .files
                .iter_mut()
                .find(|(_, file)| file.inode == ino)
            else {
                reply.error(Errno::ENOENT);
                return;
            };

            file.atime = SystemTime::now();
            name.clone()
        };

        // Locate the encrypted file.
        let storage_path = self.data_dir.join(format!("{name}.qv"));

        // Decrypt the file using the ML-KEM private key.
        let plaintext = match load_encrypted_file(
            &storage_path,
            &self.private_key,
        ) {
            Ok(data) => data,
            Err(error) => {
                eprintln!("Failed to decrypt file: {error:?}");
                reply.error(Errno::EIO);
                return;
            }
        };

        // Calculate the requested portion of plaintext.
        let contents = plaintext.as_slice();

        let Ok(start) = usize::try_from(offset) else {
            reply.data(&[]);
            return;
        };

        if start >= contents.len() {
            reply.data(&[]);
            return;
        }

        let end = start
            .saturating_add(size as usize)
            .min(contents.len());

        // Return decrypted data to the application.
        reply.data(&contents[start..end]);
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

    // Find both the filename and its file entry.
    let Some((name, file)) = state
        .files
        .iter_mut()
        .find(|(_, file)| file.inode == ino)
    else {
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

    // Prepare updated content without changing the original.
    let mut updated_content = file.content.clone();

    if end > updated_content.len() {
        updated_content.resize(end, 0);
    }

    updated_content[start..end].copy_from_slice(data);

    // Store the updated content in encrypted form.
    let storage_path = self.data_dir.join(format!("{name}.qv"));

    if let Err(error) = store_encrypted_file(
        &storage_path,
        &updated_content,
        &self.public_key,
    ) {
        eprintln!("Failed to save encrypted file: {error:?}");
        reply.error(Errno::EIO);
        return;
    }

    // Update RAM only after encrypted storage succeeds.
    file.content = updated_content;

    let now = SystemTime::now();
    file.mtime = now;
    file.ctime = now;

    reply.written(data.len() as u32);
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
    use cli::VaultCommand;

    let command = match cli::parse_arguments() {
        Ok(command) => command,
        Err(error) => {
            eprintln!("{error}");
            std::process::exit(1);
        }
    };

    match command {
        VaultCommand::Init { vault_path } => {
    let path = std::path::Path::new(&vault_path);

    if path.exists() {
        eprintln!("Vault already exists.");
        std::process::exit(1);
    }
    
    let password = match cli::prompt_master_password() {
        Ok(password) if !password.is_empty() => password,
        Ok(_) => {
            eprintln!("Password cannot be empty.");
            std::process::exit(1);
        }
        Err(error) => {
            eprintln!("{error}");
            std::process::exit(1);
        }
    };

    let master_key = match initialize_vault(
        path,
        password.as_bytes(),
    ) {
        Ok(key) => key,
        Err(error) => {
            eprintln!("Vault initialization failed: {error}");
            std::process::exit(1);
        }
    };

    drop(password);

    if let Err(error) = store_vault_keys(
        path,
        master_key.as_slice(),
    ) {
        eprintln!("Vault key storage failed: {error}");
        std::process::exit(1);
    }

    println!("QuantumVault initialized successfully!");
    println!("Vault location: {}", vault_path);
}

        
VaultCommand::Mount {
    vault_path,
    mount_point,
} => {
    let path = std::path::Path::new(&vault_path);

    // Step 1: Validate vault.
    if let Err(error) = cli::validate_vault_path(&vault_path) {
        eprintln!("Vault validation failed: {error}");
        std::process::exit(1);
    }

    // Step 2: Validate mount point.
    let mount_path = std::path::Path::new(&mount_point);

    if !mount_path.is_dir() {
        eprintln!("Mount point must be an existing directory.");
        std::process::exit(1);
    }

    // Step 3: Read vault metadata.
    let metadata_bytes = match std::fs::read(path.join("metadata.bin")) {
        Ok(bytes) => bytes,
        Err(error) => {
            eprintln!("Could not read vault metadata: {error}");
            std::process::exit(1);
        }
    };

    let metadata: VaultMetadata =
        match bincode::deserialize(&metadata_bytes) {
            Ok(metadata) => metadata,
            Err(error) => {
                eprintln!("Invalid vault metadata: {error}");
                std::process::exit(1);
            }
        };

    if metadata.version != 1 || metadata.salt.len() != 16 {
        eprintln!("Unsupported or invalid vault metadata.");
        std::process::exit(1);
    }

    // Step 4: Ask for master password.
    let password = match cli::prompt_master_password() {
        Ok(password) if !password.is_empty() => password,
        Ok(_) => {
            eprintln!("Password cannot be empty.");
            std::process::exit(1);
        }
        Err(error) => {
            eprintln!("{error}");
            std::process::exit(1);
        }
    };

    // Step 5: Derive master key using Argon2id.
    let master_key = match derive_master_key(
        password.as_bytes(),
        &metadata.salt,
    ) {
        Ok(key) => key,
        Err(error) => {
            eprintln!("Key derivation failed: {error}");
            std::process::exit(1);
        }
    };

    drop(password);

    // Step 6: Recover the ML-KEM-768 key pair.
    let (public_key, private_key) = match load_vault_keys(
        path,
        master_key.as_slice(),
    ) {
        Ok(keys) => keys,
        Err(error) => {
            eprintln!("Vault unlocking failed: {error}");
            std::process::exit(1);
        }
    };

    println!("Vault unlocked successfully!");
    println!("Recovered public key length: {} bytes", public_key.len());

    // Step 7: Start FUSE.
    println!("Starting QuantumVault filesystem...");
    println!("Vault: {}", vault_path);
    println!("Mount point: {}", mount_point);

    let mut config = Config::default();

    config.mount_options.push(
        MountOption::FSName("QuantumVault".to_string()),
    );

    
let filesystem = match QuantumVaultFS::new(
    path.to_path_buf(),
    public_key,
    private_key,
) {
    Ok(fs) => fs,
    Err(error) => {
        eprintln!("Vault initialization failed: {error}");
        std::process::exit(1);
    }
};

if let Err(error) = fuser::mount(
    filesystem,
    mount_path,
    &config,
) {
    eprintln!("Mount failed: {error}");
    std::process::exit(1);
}
}

    VaultCommand::Umount { mount_point } => {
        match cli::unmount_filesystem(&mount_point) {
            Ok(()) => {
                println!("QuantumVault unmounted successfully!");
            }
            Err(e) => {
                eprintln!("Unmount failed: {}", e);
                std::process::exit(1);
            }
        }
    }
}
}
