#include "zerin.h"
#include <string.h>

// Currently only HTTP/S is implemented (Phase 1)
// DNS, SMB, TCP, WebSocket transports will be added in Phase 4

// Get the default transport (HTTP/S)
transport_t *transport_get_default(void) {
    return &transport_https;
}
