
use std::ffi::c_int;

// Rust declarations for the C crypto engine.
//
// Safety requirements:
// - All pointers must refer to valid buffers of the supplied lengths.
// - Output buffers must be writable.
// - Input buffers must remain valid for the duration of the call.
// - C must not retain any supplied pointer after returning.

unsafe extern "C" {
    /// Adds two signed integers using C.
    pub fn crypto_add(a: i32, b: i32) -> i32;

    /// Applies XOR to a mutable byte buffer.
    pub fn crypto_xor_buffer(data: *mut u8, len: usize, key: u8) -> c_int;

    // ML-KEM-768 declarations

    pub fn crypto_mlkem768_get_sizes(
        public_key_len: *mut usize,
        secret_key_len: *mut usize,
        ciphertext_len: *mut usize,
        shared_secret_len: *mut usize,
    ) -> c_int;

    pub fn crypto_mlkem768_keypair(
        public_key: *mut u8,
        public_key_len: usize,
        secret_key: *mut u8,
        secret_key_len: usize,
    ) -> c_int;

    pub fn crypto_mlkem768_encapsulate(
        ciphertext: *mut u8,
        ciphertext_len: usize,
        shared_secret: *mut u8,
        shared_secret_len: usize,
        public_key: *const u8,
        public_key_len: usize,
    ) -> c_int;

    pub fn crypto_mlkem768_decapsulate(
        shared_secret: *mut u8,
        shared_secret_len: usize,
        ciphertext: *const u8,
        ciphertext_len: usize,
        secret_key: *const u8,
        secret_key_len: usize,
    ) -> c_int;

    // ML-DSA-65 declarations

    /// Retrieves ML-DSA-65 buffer sizes.
    pub fn crypto_mldsa65_get_sizes(
        public_key_len: *mut usize,
        secret_key_len: *mut usize,
        signature_len: *mut usize,
    ) -> c_int;

    /// Generates an ML-DSA-65 signing keypair.
    pub fn crypto_mldsa65_keypair(
        public_key: *mut u8,
        public_key_len: usize,
        secret_key: *mut u8,
        secret_key_len: usize,
    ) -> c_int;

    /// Signs a message using the ML-DSA-65 secret key.
    pub fn crypto_mldsa65_sign(
        signature: *mut u8,
        signature_capacity: usize,
        signature_len: *mut usize,
        message: *const u8,
        message_len: usize,
        secret_key: *const u8,
        secret_key_len: usize,
    ) -> c_int;

    /// Verifies an ML-DSA-65 digital signature.
    pub fn crypto_mldsa65_verify(
        message: *const u8,
        message_len: usize,
        signature: *const u8,
        signature_len: usize,
        public_key: *const u8,
        public_key_len: usize,
    ) -> c_int;

    /// Clears sensitive memory through liboqs.
    pub fn crypto_secure_cleanse(data: *mut u8, len: usize);
}
