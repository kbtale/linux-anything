#include "boundaries.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

int ws_ipc_roundtrip(const char *payload, char *reply, size_t cap) {
    if (!payload || !reply || cap < 5) {
        return -1;
    }
    const char *tmp = getenv("TMPDIR");
    if (!tmp || !tmp[0]) {
        tmp = "/tmp";
    }
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    int n = snprintf(addr.sun_path, sizeof(addr.sun_path), "%s/ws-ipc-%ld.sock", tmp, (long)getpid());
    if (n <= 0 || (size_t)n >= sizeof(addr.sun_path)) {
        return -1;
    }
    unlink(addr.sun_path);
    int srv = socket(AF_UNIX, SOCK_STREAM, 0);
    if (srv < 0) {
        return -1;
    }
    if (bind(srv, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(srv, 1) != 0) {
        close(srv);
        unlink(addr.sun_path);
        return -1;
    }
    int cli = socket(AF_UNIX, SOCK_STREAM, 0);
    if (cli < 0 || connect(cli, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        if (cli >= 0) {
            close(cli);
        }
        close(srv);
        unlink(addr.sun_path);
        return -1;
    }
    int acc = accept(srv, NULL, NULL);
    if (acc < 0) {
        close(cli);
        close(srv);
        unlink(addr.sun_path);
        return -1;
    }
    size_t plen = strlen(payload);
    if (send(cli, payload, plen, 0) != (ssize_t)plen) {
        close(acc);
        close(cli);
        close(srv);
        unlink(addr.sun_path);
        return -1;
    }
    shutdown(cli, SHUT_WR);
    char buf[512];
    ssize_t got = recv(acc, buf, sizeof(buf) - 1, 0);
    if (got < 0) {
        close(acc);
        close(cli);
        close(srv);
        unlink(addr.sun_path);
        return -1;
    }
    buf[got] = '\0';
    char out[528];
    int olen = snprintf(out, sizeof(out), "ipc:%s", buf);
    if (olen <= 0 || send(acc, out, (size_t)olen, 0) != (ssize_t)olen) {
        close(acc);
        close(cli);
        close(srv);
        unlink(addr.sun_path);
        return -1;
    }
    shutdown(acc, SHUT_WR);
    ssize_t rlen = recv(cli, reply, cap - 1, 0);
    close(acc);
    close(cli);
    close(srv);
    unlink(addr.sun_path);
    if (rlen < 0) {
        return -1;
    }
    reply[rlen] = '\0';
    return 0;
}
