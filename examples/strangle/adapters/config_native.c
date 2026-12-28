#include "boundaries.h"
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int resolve_path(char *buf, size_t cap) {
    const char *explicit_path = getenv("LA_PREFERENCE");
    if (explicit_path && explicit_path[0]) {
        int n = snprintf(buf, cap, "%s", explicit_path);
        return (n > 0 && (size_t)n < cap) ? 0 : -1;
    }
    const char *xdg = getenv("XDG_CONFIG_HOME");
    if (xdg && xdg[0] == '/') {
        int n = snprintf(buf, cap, "%s/workstation/preference", xdg);
        return (n > 0 && (size_t)n < cap) ? 0 : -1;
    }
    const char *home = getenv("HOME");
    if (home && home[0] == '/') {
        int n = snprintf(buf, cap, "%s/.config/workstation/preference", home);
        return (n > 0 && (size_t)n < cap) ? 0 : -1;
    }
    return -1;
}

static int ensure_parent(const char *path) {
    char tmp[1024];
    size_t len = strlen(path);
    if (len >= sizeof(tmp)) {
        return -1;
    }
    memcpy(tmp, path, len + 1);
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            if (mkdir(tmp, 0700) != 0 && errno != EEXIST) {
                return -1;
            }
            *p = '/';
        }
    }
    return 0;
}

int ws_config_set(const char *value) {
    char path[1024];
    char tmp_path[1088];
    if (!value || resolve_path(path, sizeof(path)) != 0 || ensure_parent(path) != 0) {
        return -1;
    }
    int n = snprintf(tmp_path, sizeof(tmp_path), "%s.tmp.%ld", path, (long)getpid());
    if (n <= 0 || (size_t)n >= sizeof(tmp_path)) {
        return -1;
    }
    FILE *fp = fopen(tmp_path, "wb");
    if (!fp) {
        return -1;
    }
    size_t len = strlen(value);
    if (len > 0 && fwrite(value, 1, len, fp) != len) {
        fclose(fp);
        unlink(tmp_path);
        return -1;
    }
    fflush(fp);
    fsync(fileno(fp));
    if (fclose(fp) != 0) {
        unlink(tmp_path);
        return -1;
    }
    if (rename(tmp_path, path) != 0) {
        unlink(tmp_path);
        return -1;
    }
    return 0;
}

int ws_config_get(char *out, size_t cap) {
    char path[1024];
    if (!out || cap == 0 || resolve_path(path, sizeof(path)) != 0) {
        return -1;
    }
    FILE *fp = fopen(path, "rb");
    if (!fp) {
        return -1;
    }
    size_t n = fread(out, 1, cap - 1, fp);
    fclose(fp);
    out[n] = '\0';
    return 0;
}

int ws_config_marker(void) {
    return 1;
}
