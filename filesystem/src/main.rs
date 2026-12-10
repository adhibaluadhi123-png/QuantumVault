use fuser::{
    Config, Errno, FileAttr, FileHandle, FileType, Filesystem, FopenFlags, Generation, INodeNo,
    LockOwner, MountOption, OpenFlags, ReplyAttr, ReplyCreate, ReplyData, ReplyDirectory,
    ReplyEntry, ReplyOpen, ReplyWrite, Request, TimeOrNow, WriteFlags,
};

use rust_ffi::key_management::{
    protect_keypair_file, protect_mldsa65_keypair_file, unprotect_keypair_file,
    unprotect_mldsa65_keypair_file,
};
use rust_ffi::recipient_encryption::{decrypt_for_recipient, encrypt_for_recipient};
use rust_ffi::safe::{
    MlDsa65KeyPair, MlKem768KeyPair, mldsa65_keypair, mldsa65_sign, mldsa65_verify,
    mlkem768_keypair,
};

use std::collections::HashMap;
use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use zeroize::Zeroize;

/// Holds a passphrase in locked memory and clears it when dropped.
struct LockedPassphrase(String);

impl LockedPassphrase {
    fn new(mut value: String) -> Result<Self, String> {
        if value.is_empty() {
            value.zeroize();
            return Err("Passphrase cannot be empty.".to_string());
        }

        let result = unsafe { libc::mlock(value.as_ptr() as *const libc::c_void, value.len()) };

        if result != 0 {
            value.zeroize();
            return Err("Unable to lock passphrase memory.".to_string());
        }

        Ok(Self(value))
    }

    fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }

    fn as_str(&self) -> &str {
        &self.0
    }
}

impl Drop for LockedPassphrase {
    fn drop(&mut self) {
        let pointer = self.0.as_ptr() as *const libc::c_void;
        let length = self.0.len();

        self.0.zeroize();

        unsafe {
            libc::munlock(pointer, length);
        }
    }
}

const TTL: Duration = Duration::from_secs(1);
const ROOT_INODE: INodeNo = INodeNo::ROOT;

const SIGNED_FILE_MAGIC: &[u8; 8] = b"QVSIG001";
const SIGNATURE_DOMAIN: &[u8] = b"QuantumVault ML-DSA-65 file signature v1\0";

fn signature_message(name: &str, content: &[u8]) -> Vec<u8> {
    let name_bytes = name.as_bytes();
    let mut message =
        Vec::with_capacity(SIGNATURE_DOMAIN.len() + 8 + name_bytes.len() + content.len());

    message.extend_from_slice(SIGNATURE_DOMAIN);
    message.extend_from_slice(&(name_bytes.len() as u64).to_be_bytes());
    message.extend_from_slice(name_bytes);
    message.extend_from_slice(content);

    message
}

fn encode_signed_file(name: &str, content: &[u8], signature: &[u8]) -> io::Result<Vec<u8>> {
    let name_bytes = name.as_bytes();

    let name_len = u32::try_from(name_bytes.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "Filename too long"))?;

    let content_len = u64::try_from(content.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "File too large"))?;

    let signature_len = u32::try_from(signature.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "Signature too large"))?;

    let mut output =
        Vec::with_capacity(8 + 4 + name_bytes.len() + 8 + content.len() + 4 + signature.len());

    output.extend_from_slice(SIGNED_FILE_MAGIC);
    output.extend_from_slice(&name_len.to_be_bytes());
    output.extend_from_slice(name_bytes);
    output.extend_from_slice(&content_len.to_be_bytes());
    output.extend_from_slice(content);
    output.extend_from_slice(&signature_len.to_be_bytes());
    output.extend_from_slice(signature);

    Ok(output)
}

fn decode_signed_file(expected_name: &str, data: &[u8]) -> io::Result<Option<(Vec<u8>, Vec<u8>)>> {
    if !data.starts_with(SIGNED_FILE_MAGIC) {
        return Ok(None);
    }

    let invalid = || io::Error::new(io::ErrorKind::InvalidData, "Invalid signed-file envelope");

    let mut cursor = 8usize;

    let read_u32 = |data: &[u8], cursor: &mut usize| -> io::Result<usize> {
        let end = cursor.checked_add(4).ok_or_else(invalid)?;
        let bytes: [u8; 4] = data
            .get(*cursor..end)
            .ok_or_else(invalid)?
            .try_into()
            .map_err(|_| invalid())?;
        *cursor = end;
        Ok(u32::from_be_bytes(bytes) as usize)
    };

    let read_u64 = |data: &[u8], cursor: &mut usize| -> io::Result<usize> {
        let end = cursor.checked_add(8).ok_or_else(invalid)?;
        let bytes: [u8; 8] = data
            .get(*cursor..end)
            .ok_or_else(invalid)?
            .try_into()
            .map_err(|_| invalid())?;
        *cursor = end;
        usize::try_from(u64::from_be_bytes(bytes)).map_err(|_| invalid())
    };

    let name_len = read_u32(data, &mut cursor)?;
    let name_end = cursor.checked_add(name_len).ok_or_else(invalid)?;
    let stored_name = data.get(cursor..name_end).ok_or_else(invalid)?;
    cursor = name_end;

    if stored_name != expected_name.as_bytes() {
        return Err(invalid());
    }

    let content_len = read_u64(data, &mut cursor)?;
    let content_end = cursor.checked_add(content_len).ok_or_else(invalid)?;
    let content = data.get(cursor..content_end).ok_or_else(invalid)?.to_vec();
    cursor = content_end;

    let signature_len = read_u32(data, &mut cursor)?;
    let signature_end = cursor.checked_add(signature_len).ok_or_else(invalid)?;
    let signature = data
        .get(cursor..signature_end)
        .ok_or_else(invalid)?
        .to_vec();

    if signature_end != data.len() {
        return Err(invalid());
    }

    Ok(Some((content, signature)))
}

struct FileEntry {
    inode: INodeNo,
    content: Vec<u8>,
    signature: Option<Vec<u8>>,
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
    keypair: MlKem768KeyPair,
    signing_keypair: MlDsa65KeyPair,
    storage_dir: PathBuf,
}

impl QuantumVaultFS {
    fn new(
        keypair: MlKem768KeyPair,
        signing_keypair: MlDsa65KeyPair,
        storage_dir: PathBuf,
    ) -> io::Result<Self> {
        let mut files = HashMap::new();
        let mut next_inode = 2u64;

        for entry in fs::read_dir(&storage_dir)? {
            let entry = entry?;
            let path = entry.path();

            if path.extension().and_then(|ext| ext.to_str()) != Some("qv") {
                continue;
            }

            let Some(encoded_name) = path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };

            let name_bytes = match decode_hex(encoded_name) {
                Some(bytes) => bytes,
                None => {
                    eprintln!("Skipping invalid encrypted filename: {:?}", path);
                    continue;
                }
            };

            let name = String::from_utf8(name_bytes).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Encrypted filename is not valid UTF-8",
                )
            })?;

            if !valid_filename(&name) {
                continue;
            }

            let encrypted_content = fs::read(&path)?;

            let decrypted =
                decrypt_for_recipient(&encrypted_content, &keypair).map_err(|error| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("Unable to decrypt stored file {:?}: {:?}", name, error),
                    )
                })?;

            let (content, signature) = match decode_signed_file(&name, &decrypted)? {
                Some((content, signature)) => {
                    let message = signature_message(&name, &content);

                    mldsa65_verify(&message, &signature, &signing_keypair.public_key).map_err(
                        |error| {
                            io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!(
                                    "ML-DSA signature verification failed for {:?}: {:?}",
                                    name, error
                                ),
                            )
                        },
                    )?;

                    println!("Verified signed file: {}", name);
                    (content, Some(signature))
                }
                None => {
                    println!("Legacy unsigned file (not verified): {}", name);
                    (decrypted, None)
                }
            };

            let now = SystemTime::now();
            let inode = INodeNo(next_inode);
            next_inode += 1;

            files.insert(
                name,
                FileEntry {
                    inode,
                    content,
                    signature,
                    permissions: 0o600,
                    atime: now,
                    mtime: now,
                    ctime: now,
                },
            );
        }

        println!("Loaded {} encrypted file(s).", files.len());

        Ok(Self {
            state: Mutex::new(FileSystemState { files, next_inode }),
            keypair,
            signing_keypair,
            storage_dir,
        })
    }

    fn persist_file(&self, name: &str, content: &[u8]) -> io::Result<Vec<u8>> {
        // Sign the filename and file contents together.
        let message = signature_message(name, content);

        let signature = mldsa65_sign(&message, &self.signing_keypair).map_err(|error| {
            io::Error::new(
                io::ErrorKind::Other,
                format!("ML-DSA signing failed: {:?}", error),
            )
        })?;

        // Create the signed envelope before encrypting it.
        let envelope = encode_signed_file(name, content, &signature)?;

        let encrypted =
            encrypt_for_recipient(&envelope, &self.keypair.public_key).map_err(|error| {
                io::Error::new(
                    io::ErrorKind::Other,
                    format!("Encryption failed: {:?}", error),
                )
            })?;

        let encoded_name = encode_hex(name.as_bytes());
        let final_path = self.storage_dir.join(format!("{}.qv", encoded_name));

        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();

        let temp_path = self.storage_dir.join(format!(
            ".{}.{}.{}.tmp",
            encoded_name,
            std::process::id(),
            timestamp
        ));

        let write_result = (|| -> io::Result<()> {
            let mut temp_file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&temp_path)?;

            temp_file.write_all(&encrypted)?;
            temp_file.sync_all()?;

            fs::rename(&temp_path, &final_path)?;

            // Best-effort directory synchronization after atomic rename.
            if let Ok(directory) = File::open(&self.storage_dir) {
                let _ = directory.sync_all();
            }

            Ok(())
        })();

        if write_result.is_err() {
            let _ = fs::remove_file(&temp_path);
        }

        write_result?;
        Ok(signature)
    }
}

impl Filesystem for QuantumVaultFS {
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
            reply.entry(&TTL, &file_attr(file), Generation(0));
        } else {
            reply.error(Errno::ENOENT);
        }
    }

    fn getattr(&self, _req: &Request, ino: INodeNo, _fh: Option<FileHandle>, reply: ReplyAttr) {
        if ino == ROOT_INODE {
            reply.attr(&TTL, &root_attr());
            return;
        }

        let state = self.state.lock().unwrap();

        if let Some(file) = state.files.values().find(|f| f.inode == ino) {
            reply.attr(&TTL, &file_attr(file));
        } else {
            reply.error(Errno::ENOENT);
        }
    }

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

        let Some(name) = state
            .files
            .iter()
            .find(|(_, file)| file.inode == ino)
            .map(|(name, _)| name.clone())
        else {
            reply.error(Errno::ENOENT);
            return;
        };

        let file = state.files.get_mut(&name).unwrap();

        if let Some(new_mode) = mode {
            file.permissions = (new_mode & 0o777) as u16;
        }

        if let Some(new_size) = size {
            let Ok(new_size) = usize::try_from(new_size) else {
                reply.error(Errno::EFBIG);
                return;
            };

            let old_content = file.content.clone();
            file.content.resize(new_size, 0);

            if self.persist_file(&name, &file.content).is_err() {
                file.content = old_content;
                reply.error(Errno::EIO);
                return;
            }

            file.mtime = SystemTime::now();
        }

        if let Some(time) = atime {
            file.atime = match time {
                TimeOrNow::Now => SystemTime::now(),
                TimeOrNow::SpecificTime(t) => t,
            };
        }

        if let Some(time) = mtime {
            file.mtime = match time {
                TimeOrNow::Now => SystemTime::now(),
                TimeOrNow::SpecificTime(t) => t,
            };
        }

        file.ctime = SystemTime::now();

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

        if !valid_filename(name) {
            reply.error(Errno::EINVAL);
            return;
        }

        let mut state = self.state.lock().unwrap();

        if state.files.contains_key(name) {
            reply.error(Errno::EEXIST);
            return;
        }

        // Sign and encrypt the empty file before making it visible.
        let signature = match self.persist_file(name, &[]) {
            Ok(signature) => signature,
            Err(error) => {
                eprintln!("Unable to persist new signed file {:?}: {}", name, error);
                reply.error(Errno::EIO);
                return;
            }
        };

        let inode = INodeNo(state.next_inode);
        state.next_inode += 1;

        let permissions = (mode & !umask & 0o777) as u16;
        let now = SystemTime::now();

        let file = FileEntry {
            inode,
            content: Vec::new(),
            signature: Some(signature),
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

    fn open(&self, _req: &Request, ino: INodeNo, _flags: OpenFlags, reply: ReplyOpen) {
        let state = self.state.lock().unwrap();

        if state.files.values().any(|file| file.inode == ino) {
            reply.opened(FileHandle(0), FopenFlags::empty());
        } else {
            reply.error(Errno::ENOENT);
        }
    }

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
        let mut state = self.state.lock().unwrap();

        // Find the filename before taking a mutable reference to the file.
        let Some(name) = state
            .files
            .iter()
            .find(|(_, file)| file.inode == ino)
            .map(|(name, _)| name.clone())
        else {
            reply.error(Errno::ENOENT);
            return;
        };

        let Some(file) = state.files.get_mut(&name) else {
            reply.error(Errno::ENOENT);
            return;
        };

        // Verify signed files before returning any plaintext.
        if let Some(signature) = file.signature.as_ref() {
            let message = signature_message(&name, &file.content);

            if mldsa65_verify(&message, signature, &self.signing_keypair.public_key).is_err() {
                eprintln!("ML-DSA signature verification failed for {:?}", name);
                reply.error(Errno::EIO);
                return;
            }
        }

        // Legacy unsigned files remain readable but are not signature-verified.
        file.atime = SystemTime::now();

        let Ok(start) = usize::try_from(offset) else {
            reply.data(&[]);
            return;
        };

        if start >= file.content.len() {
            reply.data(&[]);
            return;
        }

        let end = start.saturating_add(size as usize).min(file.content.len());

        reply.data(&file.content[start..end]);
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

        let Some(name) = state
            .files
            .iter()
            .find(|(_, file)| file.inode == ino)
            .map(|(name, _)| name.clone())
        else {
            reply.error(Errno::ENOENT);
            return;
        };

        let file = state.files.get_mut(&name).unwrap();

        let Ok(start) = usize::try_from(offset) else {
            reply.error(Errno::EFBIG);
            return;
        };

        let Some(end) = start.checked_add(data.len()) else {
            reply.error(Errno::EFBIG);
            return;
        };

        // Preserve both content and signature for rollback.
        let old_content = file.content.clone();
        let old_signature = file.signature.clone();

        if end > file.content.len() {
            file.content.resize(end, 0);
        }

        file.content[start..end].copy_from_slice(data);

        // Sign and persist the updated content before confirming the write.
        match self.persist_file(&name, &file.content) {
            Ok(new_signature) => {
                file.signature = Some(new_signature);
            }
            Err(error) => {
                eprintln!("Unable to persist signed file {:?}: {}", name, error);
                file.content = old_content;
                file.signature = old_signature;
                reply.error(Errno::EIO);
                return;
            }
        }

        let now = SystemTime::now();
        file.mtime = now;
        file.ctime = now;

        reply.written(data.len() as u32);
    }
}

fn valid_filename(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && name.len() <= 100
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains('\0')
}

fn encode_hex(data: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";

    let mut output = String::with_capacity(data.len() * 2);

    for byte in data {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }

    output
}

fn decode_hex(value: &str) -> Option<Vec<u8>> {
    if value.len() % 2 != 0 {
        return None;
    }

    let mut output = Vec::with_capacity(value.len() / 2);

    for pair in value.as_bytes().chunks_exact(2) {
        let high = (pair[0] as char).to_digit(16)?;
        let low = (pair[1] as char).to_digit(16)?;

        output.push(((high << 4) | low) as u8);
    }

    Some(output)
}

fn set_private_permissions(path: &Path) -> io::Result<()> {
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
}

fn load_or_create_keypairs(
    key_path: &Path,
    signing_key_path: &Path,
    storage_dir: &Path,
) -> Result<(MlKem768KeyPair, MlDsa65KeyPair), String> {
    if key_path.exists() {
        println!("Existing QuantumVault ML-KEM key found.");

        let passphrase = LockedPassphrase::new(
            rpassword::prompt_password("Enter QuantumVault passphrase: ")
                .map_err(|error| error.to_string())?,
        )?;

        let result = (|| {
            let kem_keypair = unprotect_keypair_file(key_path, passphrase.as_bytes())
                .map_err(|error| format!("Unable to unlock ML-KEM keypair: {:?}", error))?;

            let signing_keypair = if signing_key_path.exists() {
                println!("Existing ML-DSA-65 signing key found.");

                unprotect_mldsa65_keypair_file(signing_key_path, passphrase.as_bytes())
                    .map_err(|error| format!("Unable to unlock ML-DSA-65 keypair: {:?}", error))?
            } else {
                println!("ML-DSA-65 signing key not found. Creating it.");

                let signing_keypair = mldsa65_keypair()
                    .map_err(|error| format!("ML-DSA key generation failed: {:?}", error))?;

                protect_mldsa65_keypair_file(
                    &signing_keypair,
                    passphrase.as_bytes(),
                    signing_key_path,
                )
                .map_err(|error| format!("Unable to protect ML-DSA-65 keypair: {:?}", error))?;

                fs::set_permissions(signing_key_path, fs::Permissions::from_mode(0o600))
                    .map_err(|error| error.to_string())?;

                println!("Protected ML-DSA-65 signing key created successfully.");
                signing_keypair
            };

            Ok((kem_keypair, signing_keypair))
        })();

        return result;
    }

    let has_existing_data = fs::read_dir(storage_dir)
        .map_err(|error| error.to_string())?
        .filter_map(Result::ok)
        .any(|entry| entry.path().extension().and_then(|ext| ext.to_str()) == Some("qv"));

    if has_existing_data || signing_key_path.exists() {
        return Err(
            "Existing encrypted data or an ML-DSA key exists, but the ML-KEM key is missing. \
             Refusing to generate replacement keys."
                .to_string(),
        );
    }

    println!("First-time QuantumVault setup.");
    println!("Create a strong passphrase to protect both private keys.");

    let passphrase = LockedPassphrase::new(
        rpassword::prompt_password("Create passphrase: ").map_err(|error| error.to_string())?,
    )?;

    let mut confirmation =
        rpassword::prompt_password("Confirm passphrase: ").map_err(|error| error.to_string())?;

    let matches = passphrase.as_str() == confirmation;
    confirmation.zeroize();

    if !matches {
        return Err("Passphrases do not match. Please try again.".to_string());
    }

    let result = (|| {
        let kem_keypair = mlkem768_keypair()
            .map_err(|error| format!("ML-KEM key generation failed: {:?}", error))?;

        let signing_keypair = mldsa65_keypair()
            .map_err(|error| format!("ML-DSA key generation failed: {:?}", error))?;

        protect_keypair_file(&kem_keypair, passphrase.as_bytes(), key_path)
            .map_err(|error| format!("Unable to protect ML-KEM key: {:?}", error))?;

        fs::set_permissions(key_path, fs::Permissions::from_mode(0o600))
            .map_err(|error| error.to_string())?;

        protect_mldsa65_keypair_file(&signing_keypair, passphrase.as_bytes(), signing_key_path)
            .map_err(|error| format!("Unable to protect ML-DSA key: {:?}", error))?;

        fs::set_permissions(signing_key_path, fs::Permissions::from_mode(0o600))
            .map_err(|error| error.to_string())?;

        println!("Protected ML-KEM-768 keypair created successfully.");
        println!("Protected ML-DSA-65 signing key created successfully.");

        Ok((kem_keypair, signing_keypair))
    })();

    result
}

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
    let app_dir =
        PathBuf::from(std::env::var("HOME").expect("HOME environment variable is not available"))
            .join(".local")
            .join("share")
            .join("quantumvault");

    let key_dir = app_dir.join("keys");
    let storage_dir = app_dir.join("files");

    fs::create_dir_all(&key_dir).expect("Unable to create QuantumVault key directory");

    fs::create_dir_all(&storage_dir).expect("Unable to create QuantumVault storage directory");

    set_private_permissions(&app_dir).expect("Unable to secure QuantumVault data directory");

    set_private_permissions(&key_dir).expect("Unable to secure key directory");

    set_private_permissions(&storage_dir).expect("Unable to secure encrypted storage directory");

    let key_path = key_dir.join("mlkem768.qvkey");
    let signing_key_path = key_dir.join("mldsa65.qvkey");

    let (keypair, signing_keypair) =
        load_or_create_keypairs(&key_path, &signing_key_path, &storage_dir).unwrap_or_else(
            |error| {
                panic!("QuantumVault initialization failed: {}", error);
            },
        );

    let filesystem = QuantumVaultFS::new(keypair, signing_keypair, storage_dir)
        .expect("Unable to initialize encrypted filesystem");

    let mountpoint = "/tmp/quantumvault_mount";

    fs::create_dir_all(mountpoint).expect("Unable to create FUSE mountpoint");

    println!("Starting QuantumVault Encrypted Filesystem...");
    println!("Mount point: {}", mountpoint);
    println!("Encrypted data directory: {}", app_dir.display());
    println!("File contents are encrypted at rest.");

    let mut config = Config::default();

    config
        .mount_options
        .push(MountOption::FSName("QuantumVault".to_string()));

    fuser::mount(filesystem, mountpoint, &config).expect("Failed to mount QuantumVault filesystem");
}

#[cfg(test)]
mod signature_tests {
    use super::*;

    fn create_signed_envelope() -> (MlDsa65KeyPair, Vec<u8>) {
        let keypair = mldsa65_keypair().expect("ML-DSA key generation failed");
        let name = "tamper_test.txt";
        let content = b"Original QuantumVault test content";

        let message = signature_message(name, content);
        let signature = mldsa65_sign(&message, &keypair).expect("Signing failed");

        let envelope =
            encode_signed_file(name, content, &signature).expect("Envelope encoding failed");

        (keypair, envelope)
    }

    #[test]
    fn valid_signed_file_is_verified() {
        let (keypair, envelope) = create_signed_envelope();

        let (content, signature) = decode_signed_file("tamper_test.txt", &envelope)
            .expect("Decoding failed")
            .expect("Signed envelope expected");

        let message = signature_message("tamper_test.txt", &content);

        assert!(mldsa65_verify(&message, &signature, &keypair.public_key).is_ok());
    }

    #[test]
    fn modified_content_is_rejected() {
        let (keypair, envelope) = create_signed_envelope();

        let (mut content, signature) = decode_signed_file("tamper_test.txt", &envelope)
            .expect("Decoding failed")
            .expect("Signed envelope expected");

        content[0] ^= 1;

        let message = signature_message("tamper_test.txt", &content);

        assert!(mldsa65_verify(&message, &signature, &keypair.public_key).is_err());
    }

    #[test]
    fn modified_signature_is_rejected() {
        let (keypair, envelope) = create_signed_envelope();

        let (content, mut signature) = decode_signed_file("tamper_test.txt", &envelope)
            .expect("Decoding failed")
            .expect("Signed envelope expected");

        signature[0] ^= 1;

        let message = signature_message("tamper_test.txt", &content);

        assert!(mldsa65_verify(&message, &signature, &keypair.public_key).is_err());
    }

    #[test]
    fn renamed_signed_file_is_rejected() {
        let (_keypair, envelope) = create_signed_envelope();

        assert!(decode_signed_file("renamed_test.txt", &envelope).is_err());
    }
}
