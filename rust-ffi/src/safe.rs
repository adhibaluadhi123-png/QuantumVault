
use crate::ffi;

/// Errors returned by the C crypto engine.
#[derive(Debug, PartialEq, Eq)]
pub enum CryptoError {
    NullPointer,
    InvalidLength,
    LibraryUnavailable,
    OperationFailed,
    VerificationFailed,
    MemoryLockFailed,
        UnknownStatus(i32),
}

/// Converts C status codes into Rust errors.
fn check_status(status: i32) -> Result<(), CryptoError> {
    match status {
        0 => Ok(()),
        -1 => Err(CryptoError::NullPointer),
        -2 => Err(CryptoError::InvalidLength),
        -3 => Err(CryptoError::LibraryUnavailable),
        -4 => Err(CryptoError::OperationFailed),
        -5 => Err(CryptoError::VerificationFailed),
        other => Err(CryptoError::UnknownStatus(other)),
    }
}

/// Holds sensitive bytes in locked memory and clears them when dropped.
pub struct SecretBytes(Vec<u8>);

impl SecretBytes {
    /// Allocates a secret buffer and locks its pages in RAM.
    fn new(mut bytes: Vec<u8>) -> Result<Self, CryptoError> {
        if bytes.is_empty() {
            return Err(CryptoError::InvalidLength);
        }

        let result = unsafe {
            libc::mlock(
                bytes.as_ptr() as *const libc::c_void,
                bytes.len(),
            )
        };

        if result != 0 {
            unsafe {
                ffi::crypto_secure_cleanse(
                    bytes.as_mut_ptr(),
                    bytes.len(),
                );
            }
            return Err(CryptoError::MemoryLockFailed);
        }

        Ok(Self(bytes))
    }

    /// Provides read-only access to the secret bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for SecretBytes {
    fn drop(&mut self) {
        unsafe {
            ffi::crypto_secure_cleanse(
                self.0.as_mut_ptr(),
                self.0.len(),
            );

            libc::munlock(
                self.0.as_ptr() as *const libc::c_void,
                self.0.len(),
            );
        }
    }
}

/* =================================
   ML-KEM-768 SAFE WRAPPERS
   ================================= */

/// An ML-KEM-768 public and secret keypair.
pub struct MlKem768KeyPair {
    pub public_key: Vec<u8>,
    secret_key: SecretBytes,
}

impl MlKem768KeyPair {
    pub(crate) fn secret_key_bytes(&self) -> &[u8] {
        self.secret_key.as_bytes()
    }

    pub(crate) fn from_parts(
        public_key: Vec<u8>,
        secret_key: Vec<u8>,
    ) -> Result<Self, CryptoError> {
        let secret_key = SecretBytes::new(secret_key)?;

        let (expected_public_len, expected_secret_len, _, _) =
            mlkem768_get_sizes()?;

        if public_key.len() != expected_public_len
            || secret_key.as_bytes().len() != expected_secret_len
        {
            return Err(CryptoError::InvalidLength);
        }

        Ok(Self {
            public_key,
            secret_key,
        })
    }
}

/// The ciphertext and shared secret produced by encapsulation.
pub struct MlKem768Encapsulation {
    pub ciphertext: Vec<u8>,
    pub shared_secret: SecretBytes,
}

/// Returns ML-KEM-768 buffer sizes.
pub fn mlkem768_get_sizes() -> Result<(usize, usize, usize, usize), CryptoError> {
    let mut public_key_len = 0;
    let mut secret_key_len = 0;
    let mut ciphertext_len = 0;
    let mut shared_secret_len = 0;

    let status = unsafe {
        ffi::crypto_mlkem768_get_sizes(
            &mut public_key_len,
            &mut secret_key_len,
            &mut ciphertext_len,
            &mut shared_secret_len,
        )
    };

    check_status(status)?;

    Ok((
        public_key_len,
        secret_key_len,
        ciphertext_len,
        shared_secret_len,
    ))
}

/// Generates an ML-KEM-768 keypair.
pub fn mlkem768_keypair() -> Result<MlKem768KeyPair, CryptoError> {
    let (public_key_len, secret_key_len, _, _) =
        mlkem768_get_sizes()?;

    let mut public_key = vec![0u8; public_key_len];
    let mut secret_key = SecretBytes::new(vec![0u8; secret_key_len])?;

    let status = unsafe {
        ffi::crypto_mlkem768_keypair(
            public_key.as_mut_ptr(),
            public_key.len(),
            secret_key.0.as_mut_ptr(),
            secret_key.0.len(),
        )
    };

    check_status(status)?;

    Ok(MlKem768KeyPair {
        public_key,
        secret_key,
    })
}

/// Creates a ciphertext and shared secret using a public key.
pub fn mlkem768_encapsulate(
    public_key: &[u8],
) -> Result<MlKem768Encapsulation, CryptoError> {
    let (_, _, ciphertext_len, shared_secret_len) =
        mlkem768_get_sizes()?;

    let mut ciphertext = vec![0u8; ciphertext_len];
    let mut shared_secret = SecretBytes::new(vec![0u8; shared_secret_len])?;

    let status = unsafe {
        ffi::crypto_mlkem768_encapsulate(
            ciphertext.as_mut_ptr(),
            ciphertext.len(),
            shared_secret.0.as_mut_ptr(),
            shared_secret.0.len(),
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

/// Recovers the shared secret using the keypair's secret key.
pub fn mlkem768_decapsulate(
    ciphertext: &[u8],
    keypair: &MlKem768KeyPair,
) -> Result<SecretBytes, CryptoError> {
    let (_, _, _, shared_secret_len) = mlkem768_get_sizes()?;

    let mut shared_secret = SecretBytes::new(vec![0u8; shared_secret_len])?;

    let status = unsafe {
        ffi::crypto_mlkem768_decapsulate(
            shared_secret.0.as_mut_ptr(),
            shared_secret.0.len(),
            ciphertext.as_ptr(),
            ciphertext.len(),
            keypair.secret_key.0.as_ptr(),
            keypair.secret_key.0.len(),
        )
    };

    check_status(status)?;

    Ok(shared_secret)
}

/* =================================
   ML-DSA-65 SAFE WRAPPERS
   ================================= */

/// An ML-DSA-65 signing keypair.
pub struct MlDsa65KeyPair {
    pub public_key: Vec<u8>,
    secret_key: SecretBytes,
}

impl MlDsa65KeyPair {
    /// Provides crate-internal access to the signing secret key.
    pub(crate) fn secret_key_bytes(&self) -> &[u8] {
        self.secret_key.as_bytes()
    }

    /// Restores a signing keypair from stored key bytes.
    pub(crate) fn from_parts(
        public_key: Vec<u8>,
        secret_key: Vec<u8>,
    ) -> Result<Self, CryptoError> {
        let secret_key = SecretBytes::new(secret_key)?;
        let (expected_public_len, expected_secret_len, _) = mldsa65_get_sizes()?;

        if public_key.len() != expected_public_len
            || secret_key.as_bytes().len() != expected_secret_len
        {
            return Err(CryptoError::InvalidLength);
        }

        let keypair = Self {
            public_key,
            secret_key,
        };

        // Confirm that the stored public and secret keys belong together.
        let challenge = b"QuantumVault ML-DSA-65 keypair consistency check";
        let signature = mldsa65_sign(challenge, &keypair)?;

        mldsa65_verify(challenge, &signature, &keypair.public_key)?;

        Ok(keypair)
    }
}

/// Returns ML-DSA-65 buffer sizes:
/// public key, secret key and signature.
pub fn mldsa65_get_sizes() -> Result<(usize, usize, usize), CryptoError> {
    let mut public_key_len = 0;
    let mut secret_key_len = 0;
    let mut signature_len = 0;

    let status = unsafe {
        ffi::crypto_mldsa65_get_sizes(
            &mut public_key_len,
            &mut secret_key_len,
            &mut signature_len,
        )
    };

    check_status(status)?;

    Ok((
        public_key_len,
        secret_key_len,
        signature_len,
    ))
}

/// Generates an ML-DSA-65 signing keypair.
pub fn mldsa65_keypair() -> Result<MlDsa65KeyPair, CryptoError> {
    let (public_key_len, secret_key_len, _) =
        mldsa65_get_sizes()?;

    let mut public_key = vec![0u8; public_key_len];
    let mut secret_key = SecretBytes::new(vec![0u8; secret_key_len])?;

    let status = unsafe {
        ffi::crypto_mldsa65_keypair(
            public_key.as_mut_ptr(),
            public_key.len(),
            secret_key.0.as_mut_ptr(),
            secret_key.0.len(),
        )
    };

    check_status(status)?;

    Ok(MlDsa65KeyPair {
        public_key,
        secret_key,
    })
}

/// Signs a message using an ML-DSA-65 secret key.
pub fn mldsa65_sign(
    message: &[u8],
    keypair: &MlDsa65KeyPair,
) -> Result<Vec<u8>, CryptoError> {
    let (_, _, signature_capacity) = mldsa65_get_sizes()?;

    let mut signature = vec![0u8; signature_capacity];
    let mut signature_len = 0usize;

    let status = unsafe {
        ffi::crypto_mldsa65_sign(
            signature.as_mut_ptr(),
            signature.len(),
            &mut signature_len,
            message.as_ptr(),
            message.len(),
            keypair.secret_key.0.as_ptr(),
            keypair.secret_key.0.len(),
        )
    };

    check_status(status)?;

    if signature_len > signature.len() {
        return Err(CryptoError::InvalidLength);
    }

    signature.truncate(signature_len);

    Ok(signature)
}

/// Verifies an ML-DSA-65 signature against a public key.
pub fn mldsa65_verify(
    message: &[u8],
    signature: &[u8],
    public_key: &[u8],
) -> Result<(), CryptoError> {
    let status = unsafe {
        ffi::crypto_mldsa65_verify(
            message.as_ptr(),
            message.len(),
            signature.as_ptr(),
            signature.len(),
            public_key.as_ptr(),
            public_key.len(),
        )
    };

    check_status(status)
}

/* =================================
   EXISTING PRACTICE FUNCTIONS
   ================================= */

/// Safely calls the C crypto_add function.
pub fn safe_add(a: i32, b: i32) -> i32 {
    unsafe {
        ffi::crypto_add(a, b)
    }
}

/// Applies XOR to a mutable byte buffer using C.
pub fn xor_buffer(
    data: &mut [u8],
    key: u8,
) -> Result<(), CryptoError> {
    let status = unsafe {
        ffi::crypto_xor_buffer(
            data.as_mut_ptr(),
            data.len(),
            key,
        )
    };

    check_status(status)
}

/* =================================
   TESTS
   ================================= */

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_secret_bytes_locks_non_empty_buffer() {
        let secret = SecretBytes::new(vec![42u8; 32])
            .expect("mlock should succeed for a small secret buffer");

        assert_eq!(secret.as_bytes(), &[42u8; 32]);
    }

    #[test]
    fn test_secret_bytes_rejects_empty_buffer() {
        let result = SecretBytes::new(Vec::new());

        assert!(matches!(result, Err(CryptoError::InvalidLength)));
    }

    #[test]
    fn test_c_function_through_rust() {
        assert_eq!(safe_add(10, 20), 30);
        assert_eq!(safe_add(-5, 2), -3);
        assert_eq!(safe_add(0, 0), 0);
    }

    #[test]
    fn test_c_buffer_processing() {
        let mut data = [0x10, 0x20, 0x30];

        let result = xor_buffer(&mut data, 0xFF);

        assert_eq!(result, Ok(()));
        assert_eq!(data, [0xEF, 0xDF, 0xCF]);
    }

    #[test]
    fn test_empty_buffer() {
        let mut data: [u8; 0] = [];

        let result = xor_buffer(&mut data, 0xFF);

        assert_eq!(result, Ok(()));
        assert_eq!(data.len(), 0);
    }

    #[test]
    fn test_null_pointer_error_mapping() {
        let status = unsafe {
            ffi::crypto_xor_buffer(
                std::ptr::null_mut(),
                1,
                0xFF,
            )
        };

        assert_eq!(
            check_status(status),
            Err(CryptoError::NullPointer)
        );
    }

    #[test]
    fn test_unknown_error_mapping() {
        assert_eq!(
            check_status(-99),
            Err(CryptoError::UnknownStatus(-99))
        );
    }

    #[test]
    fn test_verification_error_mapping() {
        assert_eq!(
            check_status(-5),
            Err(CryptoError::VerificationFailed)
        );
    }

    #[test]
    fn test_buffer_boundary_safety() {
        let mut data = [0x10, 0x20, 0x30, 0x40];

        let result = xor_buffer(&mut data[..2], 0xFF);

        assert_eq!(result, Ok(()));
        assert_eq!(data, [0xEF, 0xDF, 0x30, 0x40]);
    }

    #[test]
    fn test_mlkem768_buffer_sizes() {
        let sizes = mlkem768_get_sizes().unwrap();

        assert_eq!(sizes, (1184, 2400, 1088, 32));
    }

    #[test]
    fn test_mlkem768_keypair_encapsulation_and_decapsulation() {
        let keypair = mlkem768_keypair().unwrap();

        assert_eq!(keypair.public_key.len(), 1184);

        let encapsulation =
            mlkem768_encapsulate(&keypair.public_key).unwrap();

        assert_eq!(encapsulation.ciphertext.len(), 1088);
        assert_eq!(encapsulation.shared_secret.as_bytes().len(), 32);

        let recovered_secret =
            mlkem768_decapsulate(&encapsulation.ciphertext, &keypair)
                .unwrap();

        assert_eq!(
            encapsulation.shared_secret.as_bytes(),
            recovered_secret.as_bytes()
        );
    }

    #[test]
    fn test_mlkem768_rejects_invalid_public_key_length() {
        let result = mlkem768_encapsulate(&[]);

        assert!(matches!(
            result,
            Err(CryptoError::InvalidLength)
        ));
    }

    #[test]
    fn test_mlkem768_keypair_restore() {
        let original = mlkem768_keypair().unwrap();

        let restored = MlKem768KeyPair::from_parts(
            original.public_key.clone(),
            original.secret_key_bytes().to_vec(),
        )
        .unwrap();

        let encapsulation =
            mlkem768_encapsulate(&restored.public_key).unwrap();

        let recovered =
            mlkem768_decapsulate(&encapsulation.ciphertext, &restored)
                .unwrap();

        assert_eq!(
            encapsulation.shared_secret.as_bytes(),
            recovered.as_bytes()
        );
    }

    #[test]
    fn test_mlkem768_keypair_restore_rejects_invalid_lengths() {
        let result =
            MlKem768KeyPair::from_parts(vec![0u8; 10], vec![0u8; 20]);

        assert!(matches!(
            result,
            Err(CryptoError::InvalidLength)
        ));
    }

    /* ML-DSA-65 tests */

    #[test]
    fn test_mldsa65_buffer_sizes() {
        let sizes = mldsa65_get_sizes().unwrap();

        assert_eq!(sizes, (1952, 4032, 3309));
    }

    #[test]
    fn test_mldsa65_keypair_generation() {
        let keypair = mldsa65_keypair().unwrap();

        assert_eq!(keypair.public_key.len(), 1952);
        assert_eq!(keypair.secret_key_bytes().len(), 4032);
    }

    #[test]
    fn test_mldsa65_keypair_restore_and_sign() {
        let original = mldsa65_keypair().unwrap();

        let restored = MlDsa65KeyPair::from_parts(
            original.public_key.clone(),
            original.secret_key_bytes().to_vec(),
        ).unwrap();

        let message = b"QuantumVault restored signing key test";
        let signature = mldsa65_sign(message, &restored).unwrap();

        assert_eq!(
            mldsa65_verify(message, &signature, &restored.public_key),
            Ok(())
        );
    }

    #[test]
    fn test_mldsa65_keypair_restore_rejects_invalid_lengths() {
        let result = MlDsa65KeyPair::from_parts(
            vec![0u8; 10],
            vec![0u8; 20],
        );

        assert!(matches!(result, Err(CryptoError::InvalidLength)));
    }

    #[test]
    fn test_mldsa65_sign_and_verify() {
        let keypair = mldsa65_keypair().unwrap();

        let message = b"QuantumVault digital signature test";

        let signature =
            mldsa65_sign(message, &keypair).unwrap();

        assert_eq!(signature.len(), 3309);

        assert_eq!(
            mldsa65_verify(
                message,
                &signature,
                &keypair.public_key
            ),
            Ok(())
        );
    }

    #[test]
    fn test_mldsa65_rejects_modified_message() {
        let keypair = mldsa65_keypair().unwrap();

        let message = b"Original QuantumVault message";
        let modified_message = b"Modified QuantumVault message";

        let signature =
            mldsa65_sign(message, &keypair).unwrap();

        assert_eq!(
            mldsa65_verify(
                modified_message,
                &signature,
                &keypair.public_key
            ),
            Err(CryptoError::VerificationFailed)
        );
    }

    #[test]
    fn test_mldsa65_rejects_invalid_signature() {
        let keypair = mldsa65_keypair().unwrap();

        let message = b"QuantumVault integrity check";
        let mut signature =
            mldsa65_sign(message, &keypair).unwrap();

        signature[0] ^= 0x01;

        assert_eq!(
            mldsa65_verify(
                message,
                &signature,
                &keypair.public_key
            ),
            Err(CryptoError::VerificationFailed)
        );
    }

    #[test]
    fn test_mldsa65_rejects_invalid_public_key_length() {
        let message = b"Test message";
        let signature = vec![0u8; 3309];
        let invalid_public_key = vec![0u8; 10];

        assert_eq!(
            mldsa65_verify(
                message,
                &signature,
                &invalid_public_key
            ),
            Err(CryptoError::InvalidLength)
        );
    }
}
