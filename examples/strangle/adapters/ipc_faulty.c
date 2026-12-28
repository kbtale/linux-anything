#include "boundaries.h"
#include <stdio.h>

int ws_ipc_roundtrip(const char *payload, char *reply, size_t cap) {
    (void)payload;
    if (!reply || cap < 16) {
        return -1;
    }
    snprintf(reply, cap, "ipc:corrupted");
    return 0;
}
