#ifndef SECURE_MEMORY_H
#define SECURE_MEMORY_H

#include <stddef.h>

typedef struct {
    void *data;
    size_t size;
    size_t allocated_size;
    int locked;
} SecureBuffer;

// Allocate memory and lock it in RAM
int secure_buffer_alloc(SecureBuffer *buffer, size_t size);

// Securely erase sensitive data
void secure_buffer_wipe(SecureBuffer *buffer);

// Securely erase a specified region of allocated memory
int secure_buffer_wipe_region(
    SecureBuffer *buffer,
    size_t offset,
    size_t length
);

// Unlock and release allocated memory
void secure_buffer_release(SecureBuffer *buffer);

#endif
