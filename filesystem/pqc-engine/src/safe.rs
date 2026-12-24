use crate::ffi;

#[derive(Debug, PartialEq)]
pub enum CryptoError {
    NullPointer,
    InvalidLength,
    LibraryUnavailable,
    OperationFailed,
    SecureMemoryAllocationFailed,
    UnknownStatus(i32),
}

fn check_status(status: i32) -> Result<(), CryptoError> {
    match status {
        0 => Ok(()),
        -1 => Err(CryptoError::NullPointer),
        -2 => Err(CryptoError::InvalidLength),
        -3 => Err(CryptoError::LibraryUnavailable),
        -4 => Err(CryptoError::OperationFailed),
        other => Err(CryptoError::UnknownStatus(other)),
    }
}

// Stores sensitive bytes in locked memory.
// Memory is wiped and released when the object is dropped.
pub struct SecretBytes {
    buffer: ffi::SecureBuffer,
}
// SAFETY:
// SecretBytes uniquely owns its secure-memory allocation.
// Moving ownership between threads is safe because the
// allocation remains valid until Drop releases it.
unsafe impl Send for SecretBytes {}

// SAFETY:
// Shared access only exposes immutable bytes through as_slice().
// Mutable access requires &mut self. The C decapsulation
// function also reads the private key without modifying it.
unsafe impl Sync for SecretBytes {}

impl SecretBytes {
    // Allocate memory using the C secure memory module.
    pub fn try_new(size: usize) -> Result<Self, CryptoError> {
        if size == 0 {
            return Err(CryptoError::InvalidLength);
        }

        let mut buffer = ffi::SecureBuffer {
            data: std::ptr::null_mut(),
            size: 0,
            allocated_size: 0,
            locked: 0,
        };

        let status = unsafe { ffi::secure_buffer_alloc(&mut buffer, size) };

        if status != 0 {
            return Err(CryptoError::SecureMemoryAllocationFailed);
        }

        // Validate the C allocation before creating Rust slices.
        let valid = !buffer.data.is_null()
            && buffer.size == size
            && buffer.allocated_size >= buffer.size
            && buffer.allocated_size > 0
            && buffer.locked == 1;

        if !valid {
            unsafe {
                ffi::secure_buffer_release(&mut buffer);
            }

            return Err(CryptoError::SecureMemoryAllocationFailed);
        }

        Ok(Self { buffer })
    }

    // Access sensitive data as an immutable slice.
    pub fn as_slice(&self) -> &[u8] {
        unsafe { std::slice::from_raw_parts(self.buffer.data as *const u8, self.buffer.size) }
    }

    // Access sensitive data as a mutable slice.
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        unsafe { std::slice::from_raw_parts_mut(self.buffer.data as *mut u8, self.buffer.size) }
    }

    // Return the currently visible buffer size.
    pub fn len(&self) -> usize {
        self.buffer.size
    }

    // Check whether the buffer is empty.
    pub fn is_empty(&self) -> bool {
        self.buffer.size == 0
    }

    // Reduce visible length and wipe the unused region.
    // The original allocation size remains unchanged.
    pub fn truncate(&mut self, new_len: usize) -> Result<(), CryptoError> {
        if new_len > self.buffer.size {
            return Err(CryptoError::InvalidLength);
        }

        let remaining = self.buffer.size - new_len;

        if remaining > 0 {
            let status =
                unsafe { ffi::secure_buffer_wipe_region(&mut self.buffer, new_len, remaining) };

            check_status(status)?;
        }

        self.buffer.size = new_len;

        Ok(())
    }

    // Get a mutable pointer for C FFI operations.
    fn as_mut_ptr(&mut self) -> *mut u8 {
        self.buffer.data as *mut u8
    }
}

// Automatically wipe, unlock and release memory.
impl Drop for SecretBytes {
    fn drop(&mut self) {
        unsafe {
            ffi::secure_buffer_release(&mut self.buffer);
        }
    }
}

// ML-KEM-768 key pair.
pub struct MlKem768KeyPair {
    pub public_key: Vec<u8>,
    pub secret_key: SecretBytes,
}

// ML-KEM-768 encapsulation result.
pub struct MlKem768Encapsulation {
    pub ciphertext: Vec<u8>,
    pub shared_secret: SecretBytes,
}

// Retrieve ML-KEM-768 buffer sizes.
pub fn mlkem768_get_sizes() -> Result<(usize, usize, usize, usize), CryptoError> {
    let (mut pk, mut sk, mut ct, mut ss) = (0, 0, 0, 0);

    let status = unsafe { ffi::crypto_mlkem768_get_sizes(&mut pk, &mut sk, &mut ct, &mut ss) };

    check_status(status)?;

    Ok((pk, sk, ct, ss))
}

// Generate an ML-KEM-768 key pair.
pub fn mlkem768_keypair() -> Result<MlKem768KeyPair, CryptoError> {
    let (pk_len, sk_len, _, _) = mlkem768_get_sizes()?;

    let mut public_key = vec![0; pk_len];

    // Allocate the secret key in locked memory.
    let mut secret_key = SecretBytes::try_new(sk_len)?;

    let status = unsafe {
        ffi::crypto_mlkem768_keypair(
            public_key.as_mut_ptr(),
            pk_len,
            secret_key.as_mut_ptr(),
            sk_len,
        )
    };

    check_status(status)?;

    Ok(MlKem768KeyPair {
        public_key,
        secret_key,
    })
}

// Encapsulate using the recipient's public key.
pub fn mlkem768_encapsulate(public_key: &[u8]) -> Result<MlKem768Encapsulation, CryptoError> {
    let (pk_len, _, ct_len, ss_len) = mlkem768_get_sizes()?;

    if public_key.len() != pk_len {
        return Err(CryptoError::InvalidLength);
    }

    let mut ciphertext = vec![0; ct_len];

    // Allocate the shared secret in locked memory.
    let mut shared_secret = SecretBytes::try_new(ss_len)?;

    let status = unsafe {
        ffi::crypto_mlkem768_encapsulate(
            ciphertext.as_mut_ptr(),
            ct_len,
            shared_secret.as_mut_ptr(),
            ss_len,
            public_key.as_ptr(),
            public_key.len(),
        )
    };

    check_status(status)?;

    Ok(MlKem768Encapsulation {
        ciphertext,
        shared_secret,
    })
}

// Decapsulate using the recipient's secret key.
pub fn mlkem768_decapsulate(
    ciphertext: &[u8],
    secret_key: &SecretBytes,
) -> Result<SecretBytes, CryptoError> {
    let (_, sk_len, ct_len, ss_len) = mlkem768_get_sizes()?;

    if ciphertext.len() != ct_len || secret_key.len() != sk_len {
        return Err(CryptoError::InvalidLength);
    }

    // Allocate the recovered shared secret in locked memory.
    let mut shared_secret = SecretBytes::try_new(ss_len)?;

    let status = unsafe {
        ffi::crypto_mlkem768_decapsulate(
            shared_secret.as_mut_ptr(),
            ss_len,
            ciphertext.as_ptr(),
            ciphertext.len(),
            secret_key.as_slice().as_ptr(),
            secret_key.len(),
        )
    };

    check_status(status)?;

    Ok(shared_secret)
}

// Unit tests.
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_mlkem768_sizes() {
        let sizes = mlkem768_get_sizes().unwrap();

        assert_eq!(sizes, (1184, 2400, 1088, 32));
    }

    #[test]
    fn test_keypair_generation() {
        let keypair = mlkem768_keypair().unwrap();

        assert_eq!(keypair.public_key.len(), 1184);
        assert_eq!(keypair.secret_key.len(), 2400);
    }

    #[test]
    fn test_encapsulation_and_decapsulation() {
        let keypair = mlkem768_keypair().unwrap();

        let encapsulation = mlkem768_encapsulate(&keypair.public_key).unwrap();

        let recovered_secret =
            mlkem768_decapsulate(&encapsulation.ciphertext, &keypair.secret_key).unwrap();

        assert_eq!(
            encapsulation.shared_secret.as_slice(),
            recovered_secret.as_slice()
        );
    }

    #[test]
    fn test_invalid_public_key_length() {
        let result = mlkem768_encapsulate(&[0u8; 10]);

        assert!(matches!(result, Err(CryptoError::InvalidLength)));
    }

    #[test]
    fn test_invalid_ciphertext_length() {
        let keypair = mlkem768_keypair().unwrap();

        let result = mlkem768_decapsulate(&[0u8; 10], &keypair.secret_key);

        assert!(matches!(result, Err(CryptoError::InvalidLength)));
    }

    #[test]
    fn test_zero_size_allocation_rejected() {
        let result = SecretBytes::try_new(0);

        assert!(matches!(result, Err(CryptoError::InvalidLength)));
    }

    #[test]
    fn test_secure_memory_allocation() {
        let buffer = SecretBytes::try_new(32).unwrap();

        assert_eq!(buffer.len(), 32);
        assert!(!buffer.is_empty());
        assert!(!buffer.buffer.data.is_null());
        assert_eq!(buffer.buffer.locked, 1);
    }

    #[test]
    fn test_secure_memory_wiping() {
        let mut buffer = SecretBytes::try_new(32).unwrap();

        buffer.as_mut_slice().fill(0xAA);

        unsafe {
            ffi::secure_buffer_wipe(&mut buffer.buffer);
        }

        assert!(buffer.as_slice().iter().all(|&byte| byte == 0));
    }

    #[test]
    fn test_secret_bytes_drop_cleanup() {
        {
            let mut secret = SecretBytes::try_new(32).unwrap();

            secret.as_mut_slice().fill(0xAA);

            assert_eq!(secret.len(), 32);
        }

        println!("SecretBytes dropped successfully.");
    }

    #[test]
    fn test_truncate_wipes_unused_region() {
        let mut buffer = SecretBytes::try_new(32).unwrap();

        buffer.as_mut_slice().fill(0xAA);

        buffer.truncate(16).unwrap();

        assert_eq!(buffer.len(), 16);

        // The remaining visible bytes must be preserved.
        assert!(buffer.as_slice().iter().all(|&b| b == 0xAA));

        // Inspect the allocated memory to verify the truncated
        // portion was actually wiped.
        let allocated = unsafe {
            std::slice::from_raw_parts(
                buffer.buffer.data as *const u8,
                buffer.buffer.allocated_size,
            )
        };

        assert!(allocated[16..32].iter().all(|&b| b == 0));
    }

    #[test]
    fn test_truncate_rejects_larger_length() {
        let mut buffer = SecretBytes::try_new(16).unwrap();

        let result = buffer.truncate(32);

        assert!(matches!(result, Err(CryptoError::InvalidLength)));
    }
}
