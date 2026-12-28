#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

static void log_fallback(const char *tag) {
    const char *path = getenv("LA_FALLBACK_LOG");
    if (!path || !path[0]) {
        return;
    }
    FILE *fp = fopen(path, "ab");
    if (!fp) {
        return;
    }
    fprintf(fp, "%s\n", tag);
    fclose(fp);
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

int compat_config_set(const char *value) {
    log_fallback("configuration:winreg_shim");
    const char *path = getenv("LA_PREFERENCE");
    if (!path || !path[0] || !value || ensure_parent(path) != 0) {
        return -1;
    }
    FILE *fp = fopen(path, "wb");
    if (!fp) {
        return -1;
    }
    size_t len = strlen(value);
    int ok = (len == 0 || fwrite(value, 1, len, fp) == len);
    if (fclose(fp) != 0) {
        ok = 0;
    }
    return ok ? 0 : -1;
}

int compat_config_get(char *out, size_t cap) {
    log_fallback("configuration:winreg_shim");
    const char *path = getenv("LA_PREFERENCE");
    if (!path || !path[0] || !out || cap == 0) {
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

int compat_ipc_roundtrip(const char *payload, char *reply, size_t cap) {
    log_fallback("ipc:named_pipe_shim");
    if (!payload || !reply || cap < 5) {
        return -1;
    }
    int n = snprintf(reply, cap, "ipc:%s", payload);
    return (n > 0 && (size_t)n < cap) ? 0 : -1;
}

static int parse_content_length(const char *headers) {
    const char *p = headers;
    while (*p) {
        if (strncasecmp(p, "Content-Length:", 15) == 0) {
            p += 15;
            while (*p == ' ' || *p == '\t') {
                p++;
            }
            return atoi(p);
        }
        const char *nl = strstr(p, "\r\n");
        if (!nl) {
            break;
        }
        p = nl + 2;
    }
    return 0;
}

static int send_http(int fd, int code, const char *reason, const char *body) {
    char resp[2048];
    int blen = (int)strlen(body);
    int n = snprintf(
        resp,
        sizeof(resp),
        "HTTP/1.1 %d %s\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
        code,
        reason,
        blen,
        body
    );
    if (n <= 0 || n >= (int)sizeof(resp)) {
        return -1;
    }
    int sent = 0;
    while (sent < n) {
        ssize_t rc = send(fd, resp + sent, (size_t)(n - sent), MSG_NOSIGNAL);
        if (rc <= 0) {
            return -1;
        }
        sent += (int)rc;
    }
    return 0;
}

int compat_net_serve(void) {
    log_fallback("networking:winsock_shim");
    const char *ready = getenv("LA_READY_FILE");
    if (!ready || !ready[0]) {
        return -1;
    }
    int srv = socket(AF_INET, SOCK_STREAM, 0);
    if (srv < 0) {
        return -1;
    }
    int one = 1;
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (bind(srv, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(srv, 8) != 0) {
        close(srv);
        return -1;
    }
    socklen_t alen = sizeof(addr);
    if (getsockname(srv, (struct sockaddr *)&addr, &alen) != 0) {
        close(srv);
        return -1;
    }
    FILE *fp = fopen(ready, "wb");
    if (!fp) {
        close(srv);
        return -1;
    }
    fprintf(fp, "%d\n", (int)ntohs(addr.sin_port));
    fclose(fp);
    int running = 1;
    while (running) {
        int cli = accept(srv, NULL, NULL);
        if (cli < 0) {
            break;
        }
        char buf[4096];
        int total = 0;
        char *sep = NULL;
        int need = 0;
        while (total < (int)sizeof(buf) - 1) {
            ssize_t rc = recv(cli, buf + total, (size_t)((int)sizeof(buf) - 1 - total), 0);
            if (rc <= 0) {
                break;
            }
            total += (int)rc;
            buf[total] = '\0';
            if (!sep) {
                sep = strstr(buf, "\r\n\r\n");
                if (sep) {
                    need = (int)((sep + 4) - buf) + parse_content_length(buf);
                }
            }
            if (sep && total >= need) {
                break;
            }
        }
        if (sep) {
            char method[16];
            char path[256];
            method[0] = '\0';
            path[0] = '\0';
            sscanf(buf, "%15s %255s", method, path);
            int clen = parse_content_length(buf);
            char *body = sep + 4;
            if (clen > 0 && clen <= (int)sizeof(buf) - 1 - (int)(body - buf)) {
                body[clen] = '\0';
            } else if (clen == 0) {
                body[0] = '\0';
            }
            if (strcmp(method, "GET") == 0 && strcmp(path, "/health") == 0) {
                send_http(cli, 200, "OK", "ok");
            } else if (strcmp(method, "POST") == 0 && strcmp(path, "/echo") == 0) {
                char out[1024];
                snprintf(out, sizeof(out), "echo:%s", body);
                send_http(cli, 200, "OK", out);
            } else if (strcmp(method, "POST") == 0 && strcmp(path, "/stop") == 0) {
                send_http(cli, 200, "OK", "bye");
                running = 0;
            } else {
                send_http(cli, 404, "Not Found", "missing");
            }
        }
        close(cli);
    }
    close(srv);
    return 0;
}
