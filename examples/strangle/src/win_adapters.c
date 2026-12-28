#define WIN32_LEAN_AND_MEAN
#include "boundaries.h"
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int ws_config_set(const char *value) {
    const char *subkey = getenv("LA_PREFERENCE");
    if (!subkey || !subkey[0] || !value) {
        return -1;
    }
    HKEY hkey = NULL;
    if (RegCreateKeyExA(HKEY_CURRENT_USER, subkey, 0, NULL, 0, KEY_SET_VALUE, NULL, &hkey, NULL) != ERROR_SUCCESS) {
        return -1;
    }
    DWORD size = (DWORD)(strlen(value) + 1);
    LONG rc = RegSetValueExA(hkey, "theme", 0, REG_SZ, (const BYTE *)value, size);
    RegCloseKey(hkey);
    return rc == ERROR_SUCCESS ? 0 : -1;
}

int ws_config_get(char *out, size_t cap) {
    const char *subkey = getenv("LA_PREFERENCE");
    if (!subkey || !subkey[0] || !out || cap == 0) {
        return -1;
    }
    HKEY hkey = NULL;
    if (RegOpenKeyExA(HKEY_CURRENT_USER, subkey, 0, KEY_QUERY_VALUE, &hkey) != ERROR_SUCCESS) {
        return -1;
    }
    DWORD type = 0;
    DWORD size = (DWORD)cap;
    LONG rc = RegQueryValueExA(hkey, "theme", NULL, &type, (BYTE *)out, &size);
    RegCloseKey(hkey);
    if (rc != ERROR_SUCCESS || (type != REG_SZ && type != REG_EXPAND_SZ)) {
        return -1;
    }
    out[cap - 1] = '\0';
    return 0;
}

static DWORD WINAPI pipe_server_proc(LPVOID param) {
    HANDLE pipe = (HANDLE)param;
    if (ConnectNamedPipe(pipe, NULL) || GetLastError() == ERROR_PIPE_CONNECTED) {
        char buf[512];
        DWORD got = 0;
        if (ReadFile(pipe, buf, sizeof(buf) - 1, &got, NULL)) {
            buf[got] = '\0';
            char reply[528];
            int n = snprintf(reply, sizeof(reply), "ipc:%s", buf);
            if (n > 0) {
                DWORD written = 0;
                WriteFile(pipe, reply, (DWORD)n, &written, NULL);
                FlushFileBuffers(pipe);
            }
        }
        DisconnectNamedPipe(pipe);
    }
    CloseHandle(pipe);
    return 0;
}

int ws_ipc_roundtrip(const char *payload, char *reply, size_t cap) {
    if (!payload || !reply || cap < 5) {
        return -1;
    }
    char name[128];
    snprintf(name, sizeof(name), "\\\\.\\pipe\\la-strangle-%lu", (unsigned long)GetCurrentProcessId());
    HANDLE pipe = CreateNamedPipeA(
        name,
        PIPE_ACCESS_DUPLEX,
        PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
        1,
        1024,
        1024,
        0,
        NULL
    );
    if (pipe == INVALID_HANDLE_VALUE) {
        return -1;
    }
    HANDLE th = CreateThread(NULL, 0, pipe_server_proc, pipe, 0, NULL);
    if (!th) {
        CloseHandle(pipe);
        return -1;
    }
    HANDLE cli = INVALID_HANDLE_VALUE;
    for (int i = 0; i < 50; i++) {
        cli = CreateFileA(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        if (cli != INVALID_HANDLE_VALUE) {
            break;
        }
        Sleep(10);
    }
    if (cli == INVALID_HANDLE_VALUE) {
        WaitForSingleObject(th, 1000);
        CloseHandle(th);
        return -1;
    }
    DWORD written = 0;
    DWORD plen = (DWORD)strlen(payload);
    BOOL ok = WriteFile(cli, payload, plen, &written, NULL) && written == plen;
    DWORD got = 0;
    if (ok) {
        ok = ReadFile(cli, reply, (DWORD)(cap - 1), &got, NULL);
    }
    CloseHandle(cli);
    WaitForSingleObject(th, 2000);
    CloseHandle(th);
    if (!ok) {
        return -1;
    }
    reply[got] = '\0';
    return 0;
}

static int parse_content_length(const char *headers) {
    const char *p = headers;
    while (*p) {
        if (_strnicmp(p, "Content-Length:", 15) == 0) {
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

static int send_http(SOCKET s, int code, const char *reason, const char *body) {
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
        int rc = send(s, resp + sent, n - sent, 0);
        if (rc <= 0) {
            return -1;
        }
        sent += rc;
    }
    return 0;
}

int ws_net_serve(void) {
    const char *ready = getenv("LA_READY_FILE");
    if (!ready || !ready[0]) {
        return -1;
    }
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        return -1;
    }
    SOCKET srv = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (srv == INVALID_SOCKET) {
        WSACleanup();
        return -1;
    }
    int one = 1;
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, (const char *)&one, sizeof(one));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (bind(srv, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(srv, 8) != 0) {
        closesocket(srv);
        WSACleanup();
        return -1;
    }
    int alen = sizeof(addr);
    if (getsockname(srv, (struct sockaddr *)&addr, &alen) != 0) {
        closesocket(srv);
        WSACleanup();
        return -1;
    }
    FILE *fp = fopen(ready, "wb");
    if (!fp) {
        closesocket(srv);
        WSACleanup();
        return -1;
    }
    fprintf(fp, "%d\n", (int)ntohs(addr.sin_port));
    fclose(fp);
    int running = 1;
    while (running) {
        SOCKET cli = accept(srv, NULL, NULL);
        if (cli == INVALID_SOCKET) {
            break;
        }
        char buf[4096];
        int total = 0;
        char *sep = NULL;
        int need = 0;
        while (total < (int)sizeof(buf) - 1) {
            int rc = recv(cli, buf + total, (int)sizeof(buf) - 1 - total, 0);
            if (rc <= 0) {
                break;
            }
            total += rc;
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
        closesocket(cli);
    }
    closesocket(srv);
    WSACleanup();
    return 0;
}
