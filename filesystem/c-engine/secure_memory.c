
#define _DEFAULT_SOURCE

#include "secure_memory.h"

#include <sys/mman.h>
#include <unistd.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>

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

    // Check for integer overflow
    if (size > SIZE_MAX - (page - 1))
        return -1;

    // Round allocation size to page boundary
    size_t allocated =
        ((size + page - 1) / page) * page;

    // Allocate anonymous memory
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

    // Lock memory pages in RAM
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

void secure_buffer_release(SecureBuffer *buffer)
{
    if (buffer == NULL || buffer->data == NULL)
        return;

    if (buffer->locked)
        munlock(buffer->data, buffer->allocated_size);

    munmap(buffer->data, buffer->allocated_size);

    buffer->data = NULL;
    buffer->size = 0;
    buffer->allocated_size = 0;
    buffer->locked = 0;
}
