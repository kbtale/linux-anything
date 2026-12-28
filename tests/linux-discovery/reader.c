#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>
#include <sys/socket.h>

int main(int argc, char **argv) {
    if (argc != 4 || !getenv("DBUS_SESSION_BUS_ADDRESS")) return 2;
    char path[4096];
    if (!realpath(argv[0], path)) return 3;
    char *leaf = strrchr(path, '/') + 1;
    if (strcmp(argv[1], "setting")) {
        strcpy(leaf, "settings.ini");
        FILE *input = fopen(path, "r");
        if (!input || fgetc(input) != 'd') return 4;
        fclose(input);
    }
    if (strcmp(argv[1], "plugin")) {
        strcpy(leaf, "libcompute.so");
        void *plugin = dlopen(path, RTLD_NOW);
        if (!plugin) return 5;
        int (*compute)(void) = dlsym(plugin, "compute");
        if (!compute || compute() != 42) return 6;
        dlclose(plugin);
    }
    if (strcmp(argv[1], "child")) {
        pid_t child = fork();
        if (child == 0) {
            execl("/usr/bin/true", "true", "sensitive-command-argument", NULL);
            _exit(1);
        }
        int status;
        if (child < 0 || waitpid(child, &status, 0) != child || status) return 7;
    }
    int pair[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair)) return 8;
    close(pair[0]);
    close(pair[1]);
    if (system("dbus-send --session --print-reply --dest=org.freedesktop.DBus / org.freedesktop.DBus.ListNames >/dev/null")) return 9;
    puts("ready");
    return 0;
}
