
#include "../secure_memory.h"

#include <stdio.h>
#include <string.h>

// Test 1: Allocate secure memory, store data, wipe and verify.
int test_secure_memory_wiping(void)
{
    SecureBuffer buffer = {0};

    printf("\nTest 1: Secure memory wiping\n");

    // Allocate 32 bytes of secure memory.
    if (secure_buffer_alloc(&buffer, 32) != 0) {
        perror("Secure memory allocation failed");
        return 1;
    }

    printf("Memory allocated and locked successfully.\n");

    // Store test secret.
    const char *secret = "QuantumVaultSecretKey";

    memcpy(buffer.data, secret, strlen(secret) + 1);

    printf("Original data: %s\n", (char *)buffer.data);

    // Securely erase the allocated memory.
    secure_buffer_wipe(&buffer);

    printf("Secure memory wiping executed.\n");

    // Verify every allocated byte is zero.
    unsigned char *bytes = (unsigned char *)buffer.data;

    for (size_t i = 0; i < buffer.allocated_size; i++) {
        if (bytes[i] != 0) {
            printf("FAILURE: Non-zero byte found at index %zu.\n", i);
            secure_buffer_release(&buffer);
            return 1;
        }
    }

    printf("SUCCESS: All allocated bytes are zero.\n");

    // Release memory.
    secure_buffer_release(&buffer);

    if (buffer.data != NULL || buffer.locked != 0) {
        printf("FAILURE: Memory cleanup verification failed.\n");
        return 1;
    }

    printf("Memory released successfully.\n");
    return 0;
}

// Test 2: Repeated allocation and cleanup.
int test_repeated_allocation(void)
{
    printf("\nTest 2: Repeated secure memory allocation\n");

    for (int i = 0; i < 100; i++) {
        SecureBuffer buffer = {0};

        // Allocate secure memory.
        if (secure_buffer_alloc(&buffer, 32) != 0) {
            printf("Allocation failed at iteration %d.\n", i + 1);
            return 1;
        }

        // Store temporary test data.
        memset(buffer.data, 0xAA, buffer.size);

        // Wipe and release memory.
        secure_buffer_release(&buffer);

        // Verify cleanup.
        if (buffer.data != NULL || buffer.locked != 0) {
            printf("Cleanup failed at iteration %d.\n", i + 1);
            return 1;
        }
    }

    printf("SUCCESS: 100 allocation and cleanup cycles completed.\n");
    return 0;
}

// Test 3: Reject invalid zero-size allocation.
int test_invalid_allocation(void)
{
    printf("\nTest 3: Invalid allocation handling\n");

    SecureBuffer buffer = {0};

    if (secure_buffer_alloc(&buffer, 0) == 0) {
        printf("FAILURE: Zero-size allocation was accepted.\n");
        secure_buffer_release(&buffer);
        return 1;
    }

    printf("SUCCESS: Zero-size allocation rejected.\n");
    return 0;
}

int main(void)
{
    printf("====================================\n");
    printf(" QUANTUMVAULT SECURE MEMORY TESTS\n");
    printf("====================================\n");

    if (test_secure_memory_wiping() != 0)
        return 1;

    if (test_repeated_allocation() != 0)
        return 1;

    if (test_invalid_allocation() != 0)
        return 1;

    printf("\n====================================\n");
    printf(" ALL SECURE MEMORY TESTS PASSED!\n");
    printf("====================================\n");

    return 0;
}
