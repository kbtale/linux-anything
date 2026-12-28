#include <dlfcn.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

extern int count(int);

static int save(int schema, const char *value) {
    FILE *file = fopen("prefs", "w");
    if (!file) return 1;
    if (fprintf(file, "%d %s\n", schema, value) < 0) return 2;
    return fclose(file);
}

static int state(const char *action) {
    if (!strcmp(action, "init")) {
        FILE *denied = fopen("/etc/passwd", "r");
        if (denied || (errno != EACCES && errno != ENOENT)) return 10;
        return save(SCHEMA, "night-mode");
    }
    char value[128];
    int schema;
    FILE *file = fopen("prefs", "r");
    if (!file || fscanf(file, "%d %127s", &schema, value) != 2) return 11;
    fclose(file);
    if (!strcmp(action, "export")) {
        if (schema != SCHEMA) return 12;
        puts(value);
        return 0;
    }
    if (schema != SCHEMA - 1 || save(-1, value)) return 13;
    const char *checkpoint = getenv("LA_MIGRATION_CHECKPOINT");
    if (checkpoint) {
        FILE *marker = fopen(checkpoint, "w");
        if (!marker || fclose(marker)) return 14;
        for (;;) pause();
    }
    return save(SCHEMA, value);
}

int main(int argc, char **argv) {
    if (argc != 2) return 1;
    if (!strcmp(argv[1], "check")) {
        int length = 0;
        while (getchar() != EOF) length++;
        printf("%d\n", count(length));
        return 0;
    }
    if (strcmp(argv[1], "version")) return state(argv[1]);
    char path[PATH_MAX];
    ssize_t n = readlink("/proc/self/exe", path, sizeof(path)-1);
    if (n <= 0) return 2;
    path[n] = 0;
    *strrchr(path, '/') = 0;
    if (chdir(path) || chdir("..")) return 3;
    void *plugin = dlopen("lib/linecheck/plugins/format.so", RTLD_NOW);
    if (!plugin) return 4;
    int (*format)(int) = dlsym(plugin, "format");
    FILE *asset = fopen("share/linecheck/version", "r");
    int version;
    if (!format || !asset || fscanf(asset, "%d", &version) != 1) return 5;
    printf("%d\n", format(version));
    fclose(asset);
    dlclose(plugin);
    return 0;
}
