#include "boundaries.h"
#include <dlfcn.h>
#include <stdlib.h>

typedef int (*net_serve_fn)(void);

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

int ws_net_serve(void) {
    void *h = open_compat();
    if (!h) {
        return -1;
    }
    net_serve_fn fn = (net_serve_fn)dlsym(h, "compat_net_serve");
    int rc = fn ? fn() : -1;
    dlclose(h);
    return rc;
}
