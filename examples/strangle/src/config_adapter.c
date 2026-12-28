#include "boundaries.h"
#include <dlfcn.h>
#include <stdlib.h>

typedef int (*cfg_set_fn)(const char *);
typedef int (*cfg_get_fn)(char *, size_t);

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

int ws_config_set(const char *value) {
    void *h = open_compat();
    if (!h) {
        return -1;
    }
    cfg_set_fn fn = (cfg_set_fn)dlsym(h, "compat_config_set");
    int rc = fn ? fn(value) : -1;
    dlclose(h);
    return rc;
}

int ws_config_get(char *out, size_t cap) {
    void *h = open_compat();
    if (!h) {
        return -1;
    }
    cfg_get_fn fn = (cfg_get_fn)dlsym(h, "compat_config_get");
    int rc = fn ? fn(out, cap) : -1;
    dlclose(h);
    return rc;
}
