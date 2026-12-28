#include "boundaries.h"
#include <stdio.h>
#include <string.h>

int main(int argc, char **argv) {
    if (argc == 4 && strcmp(argv[1], "config") == 0 && strcmp(argv[2], "set") == 0) {
        return ws_config_set(argv[3]) == 0 ? 0 : 1;
    }
    if (argc == 3 && strcmp(argv[1], "config") == 0 && strcmp(argv[2], "get") == 0) {
        char buf[512];
        if (ws_config_get(buf, sizeof(buf)) != 0) {
            return 1;
        }
        printf("%s\n", buf);
        return 0;
    }
    if (argc == 4 && strcmp(argv[1], "ipc") == 0 && strcmp(argv[2], "ping") == 0) {
        char reply[512];
        if (ws_ipc_roundtrip(argv[3], reply, sizeof(reply)) != 0) {
            return 1;
        }
        printf("%s\n", reply);
        return 0;
    }
    if (argc == 2 && strcmp(argv[1], "serve") == 0) {
        return ws_net_serve() == 0 ? 0 : 1;
    }
    fprintf(stderr, "invalid command\n");
    return 2;
}
