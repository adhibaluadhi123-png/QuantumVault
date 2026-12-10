
#include "../secure_memory.h"

#include <stdio.h>
#include <string.h>

int main(void)
{
    SecureBuffer buffer = {0};

    printf("Testing secure memory allocation...\n");

    if (secure_buffer_alloc(&buffer, 32) != 0) {
        perror("Secure memory allocation failed");
        return 1;
    }

    printf("Memory allocated successfully.\n");

    printf("Requested size: %zu bytes\n", buffer.size);
    printf("Allocated size: %zu bytes\n",
           buffer.allocated_size);

    if (buffer.locked) {
        printf("Memory successfully locked using mlock().\n");
    }

    const char *message = "QuantumVault";

    memcpy(buffer.data, message, strlen(message) + 1);

    printf("Stored test data: %s\n", (char *)buffer.data);

    secure_buffer_release(&buffer);

    printf("Memory released successfully.\n");

    if (buffer.data == NULL && !buffer.locked) {
        printf("Cleanup verification successful.\n");
    }

    return 0;
}
