
#define _DEFAULT_SOURCE

#include "secure_memory.h"

#include <sys/mman.h>
#include <unistd.h>
#include <stdint.h>
#include <string.h>

int secure_buffer_alloc(SecureBuffer *buffer, size_t size)
{
    if (buffer == NULL || size == 0)
        return -1;

    buffer->data = NULL;
    buffer->size = 0;
    buffer->allocated_size = 0;
    buffer->locked = 0;

    long page_size = sysconf(_SC_PAGESIZE);

    if (page_size <= 0)
        return -1;

    size_t page = (size_t)page_size;

    if (size > SIZE_MAX - (page - 1))
        return -1;

    size_t allocated =
        ((size + page - 1) / page) * page;

    void *memory = mmap(
        NULL,
        allocated,
        PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS,
        -1,
        0
    );

    if (memory == MAP_FAILED)
        return -1;

    if (mlock(memory, allocated) != 0) {
        munmap(memory, allocated);
        return -1;
    }

    buffer->data = memory;
    buffer->size = size;
    buffer->allocated_size = allocated;
    buffer->locked = 1;

    return 0;
}

// Securely erase the allocated memory
void secure_buffer_wipe(SecureBuffer *buffer)
{
    if (buffer == NULL || buffer->data == NULL)
        return;

    explicit_bzero(buffer->data, buffer->allocated_size);
}

int secure_buffer_wipe_region(
    SecureBuffer *buffer,
    size_t offset,
    size_t length
)
{
    if (buffer == NULL || buffer->data == NULL)
        return -1;

    if (offset > buffer->allocated_size ||
        length > buffer->allocated_size - offset)
        return -1;

    explicit_bzero(
        (uint8_t *)buffer->data + offset,
        length
    );

    return 0;
}

// Release securely allocated memory
void secure_buffer_release(SecureBuffer *buffer)
{
    if (buffer == NULL || buffer->data == NULL)
        return;

    // First erase sensitive information
    secure_buffer_wipe(buffer);

    // Then unlock memory
    if (buffer->locked)
        munlock(buffer->data, buffer->allocated_size);

    // Finally release memory
    munmap(buffer->data, buffer->allocated_size);

    buffer->data = NULL;
    buffer->size = 0;
    buffer->allocated_size = 0;
    buffer->locked = 0;
}
