use std::ffi::{c_int, c_uchar, c_void};

// Must match the C SecureBuffer structure exactly.
#[repr(C)]
pub struct SecureBuffer {
    pub data: *mut c_void,
    pub size: usize,
    pub allocated_size: usize,
    pub locked: c_int,
}

unsafe extern "C" {
    pub fn crypto_mlkem768_get_sizes(
        public_key_len: *mut usize,
        secret_key_len: *mut usize,
        ciphertext_len: *mut usize,
        shared_secret_len: *mut usize,
    ) -> c_int;

    pub fn crypto_mlkem768_keypair(
        public_key: *mut c_uchar,
        public_key_len: usize,
        secret_key: *mut c_uchar,
        secret_key_len: usize,
    ) -> c_int;

    pub fn crypto_mlkem768_encapsulate(
        ciphertext: *mut c_uchar,
        ciphertext_len: usize,
        shared_secret: *mut c_uchar,
        shared_secret_len: usize,
        public_key: *const c_uchar,
        public_key_len: usize,
    ) -> c_int;

    pub fn crypto_mlkem768_decapsulate(
        shared_secret: *mut c_uchar,
        shared_secret_len: usize,
        ciphertext: *const c_uchar,
        ciphertext_len: usize,
        secret_key: *const c_uchar,
        secret_key_len: usize,
    ) -> c_int;

    pub fn crypto_secure_cleanse(
        data: *mut c_uchar,
        len: usize,
    );

    // Secure memory allocation and cleanup.
    pub fn secure_buffer_alloc(
        buffer: *mut SecureBuffer,
        size: usize,
    ) -> c_int;

    pub fn secure_buffer_wipe(
        buffer: *mut SecureBuffer,
    );
    
    pub fn secure_buffer_wipe_region(
    buffer: *mut SecureBuffer,
    offset: usize,
    length: usize,
) -> c_int;

    pub fn secure_buffer_release(
        buffer: *mut SecureBuffer,
    );
}

