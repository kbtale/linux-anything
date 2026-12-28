#include "boundaries.h"
#include <dlfcn.h>
#include <stdlib.h>

typedef int (*ipc_rt_fn)(const char *, char *, size_t);

static void *open_compat(void) {
    const char *env_path = getenv("LA_COMPAT_LIB");
    if (env_path && env_path[0]) {
        return dlopen(env_path, RTLD_NOW);
    }
    void *h = dlopen("libwincompat.so", RTLD_NOW);
    if (!h) {
        h = dlopen("compat/win_runtime/libwincompat.so", RTLD_NOW);
    }
    return h;
}

int ws_ipc_roundtrip(const char *payload, char *reply, size_t cap) {
    void *h = open_compat();
    if (!h) {
        return -1;
    }
    ipc_rt_fn fn = (ipc_rt_fn)dlsym(h, "compat_ipc_roundtrip");
    int rc = fn ? fn(payload, reply, cap) : -1;
    dlclose(h);
    return rc;
}
