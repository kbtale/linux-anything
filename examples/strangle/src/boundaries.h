#ifndef WS_BOUNDARIES_H
#define WS_BOUNDARIES_H

#include <stddef.h>

int ws_config_set(const char *value);
int ws_config_get(char *out, size_t cap);
int ws_ipc_roundtrip(const char *payload, char *reply, size_t cap);
int ws_net_serve(void);

#endif
