#include "../secure_memory.h"

#include <stdio.h>
#include <string.h>

int main(void)
{
    SecureBuffer buffer = {0};

    printf("Testing secure memory wiping...\n");

    // Allocate secure memory
    if (secure_buffer_alloc(&buffer, 32) != 0) {
        perror("Secure memory allocation failed");
        return 1;
    }

    printf("Memory allocated and locked successfully.\n");

    // Store test secret
    const char *secret = "QuantumVaultSecretKey";

    memcpy(buffer.data, secret, strlen(secret) + 1);

    printf("Original data: %s\n", (char *)buffer.data);

    // Securely erase the memory
    secure_buffer_wipe(&buffer);

    printf("Secure memory wiping executed.\n");

    // Verify every allocated byte is zero
    int wiped = 1;

    unsigned char *bytes = (unsigned char *)buffer.data;

    for (size_t i = 0; i < buffer.allocated_size; i++) {
        if (bytes[i] != 0) {
            wiped = 0;
            break;
        }
    }

    if (wiped) {
        printf("SUCCESS: All allocated bytes are zero.\n");
    } else {
        printf("FAILURE: Memory contains non-zero bytes.\n");
        secure_buffer_release(&buffer);
        return 1;
    }

    // Release memory
    secure_buffer_release(&buffer);

    printf("Memory released successfully.\n");

    if (buffer.data == NULL && !buffer.locked) {
        printf("Cleanup verification successful.\n");
    }

    return 0;
}
