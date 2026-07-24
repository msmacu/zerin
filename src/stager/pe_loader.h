#ifndef STAGER_PE_LOADER_H
#define STAGER_PE_LOADER_H

#include <windows.h>

// Load a PE image from a memory buffer and execute its entry point.
// Returns 0 on success, -1 on failure.
int pe_load_and_execute(const unsigned char *pe_data, size_t pe_size);

#endif
