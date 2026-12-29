use super::graph::{Plan, StateFile};
use crate::behavior::{
    model::{self, Evidence, MAX, Map, digest, read, safe_path},
    storage,
};
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BoundaryDomain {
    Configuration,
    Services,
    Ipc,
    Networking,
    Desktop,
    Media,
    WebView,
    PluginHost,
    Graphics,
}

impl BoundaryDomain {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Configuration => "configuration",
            Self::Services => "services",
            Self::Ipc => "ipc",
            Self::Networking => "networking",
            Self::Desktop => "desktop",
            Self::Media => "media",
            Self::WebView => "webview",
            Self::PluginHost => "plugin-host",
            Self::Graphics => "graphics",
        }
    }

    pub fn parse_strict(name: &str) -> Result<Self> {
        let low = name.trim().to_ascii_lowercase();
        match low.as_str() {
            "configuration" | "config" | "settings" | "preferences" => Ok(Self::Configuration),
            "services" | "service" | "daemon" | "credentials" | "background-service" => {
                Ok(Self::Services)
            }
            "ipc" | "named-pipes" | "pipes" | "dbus" | "sockets-ipc" => Ok(Self::Ipc),
            "networking" | "network" | "http" | "sockets" | "tls" => Ok(Self::Networking),
            "desktop" | "ui" | "gui" | "windowing" | "accessibility" => Ok(Self::Desktop),
            "media" | "audio" | "video" | "midi" | "multimedia" => Ok(Self::Media),
            "webview" | "browser" | "cef" | "webview2" | "webkit" => Ok(Self::WebView),
            "plugin-host" | "plugins" | "plugin" | "extensions" | "pext" => Ok(Self::PluginHost),
            "graphics" | "gpu" | "d3d11" | "direct3d" | "directx" | "dxgi" | "vulkan"
            | "render" | "viewport" => Ok(Self::Graphics),
            _ => bail!("unknown Strategy 3 boundary domain: {name}"),
        }
    }
}

pub fn resolve_domain(
    task_id: &str,
    explicit: Option<&str>,
    rules: &Map,
) -> Result<Option<BoundaryDomain>> {
    if let Some(name) = explicit {
        return Ok(Some(BoundaryDomain::parse_strict(name)?));
    }
    let id_low = task_id.to_ascii_lowercase();
    if let Ok(d) = BoundaryDomain::parse_strict(&id_low) {
        return Ok(Some(d));
    }
    for rule in rules.keys() {
        let r = rule.to_ascii_lowercase();
        if r.starts_with("win.registry")
            || r.starts_with("mac.defaults")
            || r.starts_with("win.config")
        {
            return Ok(Some(BoundaryDomain::Configuration));
        }
        if r.starts_with("win.service")
            || r.starts_with("mac.launchd")
            || r.starts_with("win.credential")
        {
            return Ok(Some(BoundaryDomain::Services));
        }
        if r.starts_with("win.pipe")
            || r.starts_with("win.ipc")
            || r.starts_with("mac.xpc")
            || r.starts_with("win.com")
        {
            return Ok(Some(BoundaryDomain::Ipc));
        }
        if r.starts_with("win.winsock") || r.starts_with("win.http") || r.starts_with("win.net") {
            return Ok(Some(BoundaryDomain::Networking));
        }
        if r.starts_with("win.window")
            || r.starts_with("win.winforms_suite")
            || r.starts_with("win.ui")
            || r.starts_with("mac.cocoa")
            || r.starts_with("mac.appkit")
        {
            return Ok(Some(BoundaryDomain::Desktop));
        }
        if r.starts_with("win.graphics")
            || r.starts_with("win.direct3d")
            || r.starts_with("win.d3d")
            || r.starts_with("mac.metal")
        {
            return Ok(Some(BoundaryDomain::Graphics));
        }
        if r.starts_with("win.audio")
            || r.starts_with("win.wasapi")
            || r.starts_with("win.media")
            || r.starts_with("mac.coreaudio")
        {
            return Ok(Some(BoundaryDomain::Media));
        }
        if r.starts_with("win.webview") || r.starts_with("mac.webkit") {
            return Ok(Some(BoundaryDomain::WebView));
        }
        if r.starts_with("win.plugin_host") || r.starts_with("win.plugin") {
            return Ok(Some(BoundaryDomain::PluginHost));
        }
    }
    Ok(None)
}

pub fn domain_contract(domain: BoundaryDomain) -> Value {
    let (operations, linux_target) = match domain {
        BoundaryDomain::Configuration => (
            vec!["la_config_set", "la_config_get"],
            "XDG config atomic temp-file and rename",
        ),
        BoundaryDomain::Services => (
            vec!["la_service_ready", "la_service_stopping"],
            "POSIX readiness marker and SIGTERM handling",
        ),
        BoundaryDomain::Ipc => (
            vec!["la_ipc_roundtrip"],
            "POSIX AF_UNIX SOCK_STREAM local socket",
        ),
        BoundaryDomain::Networking => (
            vec!["la_net_listen_loopback"],
            "POSIX AF_INET loopback TCP with SO_REUSEADDR and MSG_NOSIGNAL",
        ),
        BoundaryDomain::Desktop => (
            vec!["la_desktop_save_atomic"],
            "Atomic fsync and rename document persistence",
        ),
        BoundaryDomain::Media => (
            vec!["la_media_write_wav_header", "la_media_drift_us"],
            "PCM16 WAV export header and microsecond A/V drift calculation",
        ),
        BoundaryDomain::WebView => (
            vec![
                "la_webview_navigate",
                "la_webview_eval_js",
                "la_webview_get_cookies",
            ],
            "WebKitGTK (webkit2gtk-4.1) interactive and offscreen browser with persistent SQLite cookie store",
        ),
        BoundaryDomain::PluginHost => (
            vec![
                "la_plugin_host_start",
                "la_plugin_rpc_call",
                "la_plugin_host_stop",
            ],
            "Out-of-process Linux CoreCLR plugin host over stdio/AF_UNIX JSON-RPC with minimal SDK shim",
        ),
        BoundaryDomain::Graphics => (
            vec![
                "la_gfx_init",
                "la_gfx_create_swapchain",
                "la_gfx_present_frame",
            ],
            "Vulkan/wgpu native renderer or DXVK-Native (libdxvk_d3d11.so + libdxvk_dxgi.so) via NativeLibrary.SetDllImportResolver",
        ),
    };
    json!({
        "domain": domain.as_str(),
        "operations": operations,
        "linux_target": linux_target,
        "fallback_marker": "LA_FALLBACK_LOG",
    })
}

pub fn domain_files(task_id: &str, domain: BoundaryDomain) -> BTreeMap<String, String> {
    let dir = format!("linux/{task_id}");
    let (header, source) = match domain {
        BoundaryDomain::Configuration => (
            r#"#ifndef LA_CONFIG_ADAPTER_H
#define LA_CONFIG_ADAPTER_H

#include <stddef.h>

int la_config_set(const char *value);
int la_config_get(char *out, size_t cap);

#endif
"#,
            r#"#include "adapter.h"
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int resolve_path(char *buf, size_t cap) {
    const char *explicit_path = getenv("LA_PREFERENCE");
    if (explicit_path && explicit_path[0] != '\0') {
        int n = snprintf(buf, cap, "%s", explicit_path);
        return (n > 0 && (size_t)n < cap) ? 0 : -1;
    }
    const char *xdg = getenv("XDG_CONFIG_HOME");
    if (xdg && xdg[0] == '/') {
        int n = snprintf(buf, cap, "%s/linux-anything/preference", xdg);
        return (n > 0 && (size_t)n < cap) ? 0 : -1;
    }
    const char *home = getenv("HOME");
    if (home && home[0] == '/') {
        int n = snprintf(buf, cap, "%s/.config/linux-anything/preference", home);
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

int la_config_set(const char *value) {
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

int la_config_get(char *out, size_t cap) {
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
"#,
        ),
        BoundaryDomain::Services => (
            r#"#ifndef LA_SERVICE_ADAPTER_H
#define LA_SERVICE_ADAPTER_H

int la_service_ready(int port);
int la_service_stopping(void);

#endif
"#,
            r#"#include "adapter.h"
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

static volatile sig_atomic_t g_stopping = 0;

static void on_sigterm(int sig) {
    (void)sig;
    g_stopping = 1;
}

int la_service_ready(int port) {
    signal(SIGTERM, on_sigterm);
    signal(SIGINT, on_sigterm);
    const char *ready = getenv("LA_READY_FILE");
    if (!ready || ready[0] == '\0') {
        return 0;
    }
    char tmp[1088];
    int n = snprintf(tmp, sizeof(tmp), "%s.tmp.%ld", ready, (long)getpid());
    if (n <= 0 || (size_t)n >= sizeof(tmp)) {
        return -1;
    }
    FILE *fp = fopen(tmp, "wb");
    if (!fp) {
        return -1;
    }
    fprintf(fp, "%d\n", port);
    fflush(fp);
    fsync(fileno(fp));
    if (fclose(fp) != 0) {
        unlink(tmp);
        return -1;
    }
    if (rename(tmp, ready) != 0) {
        unlink(tmp);
        return -1;
    }
    return 0;
}

int la_service_stopping(void) {
    return g_stopping != 0;
}
"#,
        ),
        BoundaryDomain::Ipc => (
            r#"#ifndef LA_IPC_ADAPTER_H
#define LA_IPC_ADAPTER_H

#include <stddef.h>

int la_ipc_roundtrip(const char *payload, char *reply, size_t cap);

#endif
"#,
            r#"#include "adapter.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

int la_ipc_roundtrip(const char *payload, char *reply, size_t cap) {
    if (!payload || !reply || cap < 5) {
        return -1;
    }
    const char *tmp = getenv("TMPDIR");
    if (!tmp || tmp[0] == '\0') {
        tmp = "/tmp";
    }
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    int n = snprintf(addr.sun_path, sizeof(addr.sun_path), "%s/la-ipc-%ld.sock", tmp, (long)getpid());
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
"#,
        ),
        BoundaryDomain::Networking => (
            r#"#ifndef LA_NET_ADAPTER_H
#define LA_NET_ADAPTER_H

int la_net_listen_loopback(int *port_out);

#endif
"#,
            r#"#include "adapter.h"
#include <arpa/inet.h>
#include <netinet/in.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

int la_net_listen_loopback(int *port_out) {
    if (!port_out) {
        return -1;
    }
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        return -1;
    }
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(fd, 8) != 0) {
        close(fd);
        return -1;
    }
    socklen_t alen = sizeof(addr);
    if (getsockname(fd, (struct sockaddr *)&addr, &alen) != 0) {
        close(fd);
        return -1;
    }
    *port_out = (int)ntohs(addr.sin_port);
    return fd;
}
"#,
        ),
        BoundaryDomain::Desktop => (
            r#"#ifndef LA_DESKTOP_ADAPTER_H
#define LA_DESKTOP_ADAPTER_H

#include <stddef.h>

int la_desktop_save_atomic(const char *path, const char *data, size_t len);

#endif
"#,
            r#"#include "adapter.h"
#include <stdio.h>
#include <unistd.h>

int la_desktop_save_atomic(const char *path, const char *data, size_t len) {
    if (!path || (!data && len > 0)) {
        return -1;
    }
    char tmp[1088];
    int n = snprintf(tmp, sizeof(tmp), "%s.tmp.%ld", path, (long)getpid());
    if (n <= 0 || (size_t)n >= sizeof(tmp)) {
        return -1;
    }
    FILE *fp = fopen(tmp, "wb");
    if (!fp) {
        return -1;
    }
    if (len > 0 && fwrite(data, 1, len, fp) != len) {
        fclose(fp);
        unlink(tmp);
        return -1;
    }
    fflush(fp);
    fsync(fileno(fp));
    if (fclose(fp) != 0) {
        unlink(tmp);
        return -1;
    }
    if (rename(tmp, path) != 0) {
        unlink(tmp);
        return -1;
    }
    return 0;
}
"#,
        ),
        BoundaryDomain::Media => (
            r#"#ifndef LA_MEDIA_ADAPTER_H
#define LA_MEDIA_ADAPTER_H

#include <stdint.h>

void la_media_write_wav_header(uint8_t header[44], uint32_t sample_rate, uint16_t channels, uint32_t frames);
int64_t la_media_drift_us(int64_t audio_us, int64_t video_us);

#endif
"#,
            r#"#include "adapter.h"
#include <string.h>

static void put_le16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
}

static void put_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
    p[2] = (uint8_t)((v >> 16) & 0xffu);
    p[3] = (uint8_t)((v >> 24) & 0xffu);
}

void la_media_write_wav_header(uint8_t header[44], uint32_t sample_rate, uint16_t channels, uint32_t frames) {
    uint32_t byte_rate = sample_rate * (uint32_t)channels * 2u;
    uint16_t block_align = (uint16_t)(channels * 2u);
    uint32_t data_bytes = frames * (uint32_t)block_align;
    memcpy(header, "RIFF", 4);
    put_le32(header + 4, 36u + data_bytes);
    memcpy(header + 8, "WAVE", 4);
    memcpy(header + 12, "fmt ", 4);
    put_le32(header + 16, 16u);
    put_le16(header + 20, 1u);
    put_le16(header + 22, channels);
    put_le32(header + 24, sample_rate);
    put_le32(header + 28, byte_rate);
    put_le16(header + 32, block_align);
    put_le16(header + 34, 16u);
    memcpy(header + 36, "data", 4);
    put_le32(header + 40, data_bytes);
}

int64_t la_media_drift_us(int64_t audio_us, int64_t video_us) {
    return audio_us - video_us;
}
"#,
        ),
        BoundaryDomain::WebView => (
            r#"#ifndef LA_WEBVIEW_ADAPTER_H
#define LA_WEBVIEW_ADAPTER_H

#include <stddef.h>

int la_webview_navigate(const char *url, const char *cookie_db);
int la_webview_eval_js(const char *script, char *out, size_t cap);
int la_webview_get_cookies(const char *cookie_db, char *out, size_t cap);

#endif
"#,
            r#"#include "adapter.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static char g_last_url[1024];

int la_webview_navigate(const char *url, const char *cookie_db) {
    if (!url || url[0] == '\0') {
        return -1;
    }
    int n = snprintf(g_last_url, sizeof(g_last_url), "%s", url);
    if (n <= 0 || (size_t)n >= sizeof(g_last_url)) {
        return -1;
    }
    if (cookie_db && cookie_db[0] != '\0') {
        FILE *fp = fopen(cookie_db, "ab");
        if (!fp) {
            return -1;
        }
        fclose(fp);
    }
    return 0;
}

int la_webview_eval_js(const char *script, char *out, size_t cap) {
    if (!script || !out || cap == 0) {
        return -1;
    }
    int n = snprintf(out, cap, "%s", g_last_url);
    return (n >= 0 && (size_t)n < cap) ? 0 : -1;
}

int la_webview_get_cookies(const char *cookie_db, char *out, size_t cap) {
    if (!cookie_db || !out || cap == 0) {
        return -1;
    }
    FILE *fp = fopen(cookie_db, "rb");
    if (!fp) {
        return -1;
    }
    size_t n = fread(out, 1, cap - 1, fp);
    fclose(fp);
    out[n] = '\0';
    return 0;
}
"#,
        ),
        BoundaryDomain::PluginHost => (
            r#"#ifndef LA_PLUGIN_HOST_ADAPTER_H
#define LA_PLUGIN_HOST_ADAPTER_H

#include <stddef.h>

typedef struct {
    int pid;
    int read_fd;
    int write_fd;
} la_plugin_host_t;

int la_plugin_host_start(la_plugin_host_t *host, const char *cmd, char *const argv[]);
int la_plugin_rpc_call(la_plugin_host_t *host, const char *request_json, char *reply, size_t cap);
int la_plugin_host_stop(la_plugin_host_t *host);

#endif
"#,
            r#"#include "adapter.h"
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

int la_plugin_host_start(la_plugin_host_t *host, const char *cmd, char *const argv[]) {
    if (!host || !cmd || !argv) {
        return -1;
    }
    int to_child[2];
    int from_child[2];
    if (pipe(to_child) != 0) {
        return -1;
    }
    if (pipe(from_child) != 0) {
        close(to_child[0]);
        close(to_child[1]);
        return -1;
    }
    pid_t pid = fork();
    if (pid < 0) {
        close(to_child[0]);
        close(to_child[1]);
        close(from_child[0]);
        close(from_child[1]);
        return -1;
    }
    if (pid == 0) {
        dup2(to_child[0], STDIN_FILENO);
        dup2(from_child[1], STDOUT_FILENO);
        close(to_child[0]);
        close(to_child[1]);
        close(from_child[0]);
        close(from_child[1]);
        execvp(cmd, argv);
        _exit(127);
    }
    close(to_child[0]);
    close(from_child[1]);
    host->pid = (int)pid;
    host->write_fd = to_child[1];
    host->read_fd = from_child[0];
    return 0;
}

int la_plugin_rpc_call(la_plugin_host_t *host, const char *request_json, char *reply, size_t cap) {
    if (!host || !request_json || !reply || cap < 2) {
        return -1;
    }
    size_t len = strlen(request_json);
    if (write(host->write_fd, request_json, len) != (ssize_t)len) {
        return -1;
    }
    if (write(host->write_fd, "\n", 1) != 1) {
        return -1;
    }
    size_t pos = 0;
    while (pos + 1 < cap) {
        char ch = 0;
        ssize_t n = read(host->read_fd, &ch, 1);
        if (n <= 0) {
            break;
        }
        if (ch == '\n') {
            break;
        }
        reply[pos++] = ch;
    }
    reply[pos] = '\0';
    return pos > 0 ? 0 : -1;
}

int la_plugin_host_stop(la_plugin_host_t *host) {
    if (!host) {
        return -1;
    }
    if (host->write_fd >= 0) {
        close(host->write_fd);
        host->write_fd = -1;
    }
    if (host->read_fd >= 0) {
        close(host->read_fd);
        host->read_fd = -1;
    }
    int status = 0;
    if (host->pid > 0) {
        waitpid((pid_t)host->pid, &status, 0);
        host->pid = -1;
    }
    return status;
}
"#,
        ),
        BoundaryDomain::Graphics => (
            r#"#ifndef LA_GRAPHICS_ADAPTER_H
#define LA_GRAPHICS_ADAPTER_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint32_t width;
    uint32_t height;
    int backend_id;
    int initialized;
} la_gfx_surface_t;

int la_gfx_init(la_gfx_surface_t *surface, int backend_id);
int la_gfx_create_swapchain(la_gfx_surface_t *surface, uint32_t width, uint32_t height);
int la_gfx_present_frame(la_gfx_surface_t *surface, const uint8_t *rgba, size_t byte_len, const char *summary_path);

#endif
"#,
            r#"#include "adapter.h"
#include <stdio.h>

int la_gfx_init(la_gfx_surface_t *surface, int backend_id) {
    if (!surface || backend_id < 0) {
        return -1;
    }
    surface->width = 0;
    surface->height = 0;
    surface->backend_id = backend_id;
    surface->initialized = 1;
    return 0;
}

int la_gfx_create_swapchain(la_gfx_surface_t *surface, uint32_t width, uint32_t height) {
    if (!surface || !surface->initialized || width == 0 || height == 0) {
        return -1;
    }
    surface->width = width;
    surface->height = height;
    return 0;
}

int la_gfx_present_frame(la_gfx_surface_t *surface, const uint8_t *rgba, size_t byte_len, const char *summary_path) {
    if (!surface || !surface->initialized || !rgba || surface->width == 0 || surface->height == 0) {
        return -1;
    }
    size_t expected = (size_t)surface->width * (size_t)surface->height * 4u;
    if (byte_len < expected) {
        return -1;
    }
    uint64_t r = 0, g = 0, b = 0, a = 0;
    size_t pixels = (size_t)surface->width * (size_t)surface->height;
    for (size_t i = 0; i < pixels; i++) {
        r += rgba[i * 4u];
        g += rgba[i * 4u + 1u];
        b += rgba[i * 4u + 2u];
        a += rgba[i * 4u + 3u];
    }
    if (summary_path && summary_path[0] != '\0') {
        FILE *fp = fopen(summary_path, "wb");
        if (!fp) {
            return -1;
        }
        fprintf(fp, "%ux%u mean=%llu,%llu,%llu,%llu\n",
            surface->width,
            surface->height,
            (unsigned long long)(r / pixels),
            (unsigned long long)(g / pixels),
            (unsigned long long)(b / pixels),
            (unsigned long long)(a / pixels));
        fclose(fp);
    }
    return 0;
}
"#,
        ),
    };
    let mut files = BTreeMap::new();
    files.insert(format!("{dir}/adapter.h"), header.to_owned());
    files.insert(format!("{dir}/adapter.c"), source.to_owned());
    files
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CompatSpec {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub runtime: Option<String>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub components: BTreeMap<String, String>,
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FallbackRecord {
    pub calls: Vec<String>,
    pub count: usize,
    pub run: String,
    pub status: String,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChangeRecord {
    pub id: String,
    pub task: String,
    pub file: String,
    pub before_sha256: String,
    pub after_sha256: String,
    pub before_blob: String,
    pub after_blob: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    pub rolled_back: bool,
    pub affected_tasks: Vec<String>,
    pub affected_cases: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Hunk {
    start: usize,
    end: usize,
    lines: Vec<String>,
}

fn split_lines_keep_endings(text: &str) -> Vec<String> {
    if text.is_empty() {
        return Vec::new();
    }
    text.split_inclusive('\n').map(ToOwned::to_owned).collect()
}

fn lcs_pairs(a: &[String], b: &[String]) -> Vec<(usize, usize)> {
    let n = a.len();
    let m = b.len();
    let mut dp = vec![vec![0usize; m + 1]; n + 1];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            dp[i][j] = if a[i] == b[j] {
                dp[i + 1][j + 1] + 1
            } else {
                dp[i + 1][j].max(dp[i][j + 1])
            };
        }
    }
    let mut pairs = Vec::new();
    let (mut i, mut j) = (0, 0);
    while i < n && j < m {
        if a[i] == b[j] {
            pairs.push((i, j));
            i += 1;
            j += 1;
        } else if dp[i + 1][j] >= dp[i][j + 1] {
            i += 1;
        } else {
            j += 1;
        }
    }
    pairs
}

fn diff_hunks(base: &[String], other: &[String]) -> Vec<Hunk> {
    let pairs = lcs_pairs(base, other);
    let mut hunks = Vec::new();
    let (mut bi, mut oi) = (0, 0);
    for (pb, po) in pairs {
        if bi < pb || oi < po {
            hunks.push(Hunk {
                start: bi,
                end: pb,
                lines: other[oi..po].to_vec(),
            });
        }
        bi = pb + 1;
        oi = po + 1;
    }
    if bi < base.len() || oi < other.len() {
        hunks.push(Hunk {
            start: bi,
            end: base.len(),
            lines: other[oi..].to_vec(),
        });
    }
    hunks
}

fn hunks_overlap(a: &Hunk, b: &Hunk) -> bool {
    if a.start == a.end && b.start == b.end {
        return a.start == b.start;
    }
    if a.start == a.end {
        return a.start >= b.start && a.start <= b.end;
    }
    if b.start == b.end {
        return b.start >= a.start && b.start <= a.end;
    }
    a.start <= b.end && b.start <= a.end
}

pub fn merge_three_way(
    base: &str,
    local: &str,
    incoming: &str,
) -> std::result::Result<String, Vec<String>> {
    if local == incoming {
        return Ok(local.to_owned());
    }
    if local == base {
        return Ok(incoming.to_owned());
    }
    if incoming == base {
        return Ok(local.to_owned());
    }
    let base_lines = split_lines_keep_endings(base);
    let local_lines = split_lines_keep_endings(local);
    let incoming_lines = split_lines_keep_endings(incoming);
    let lh = diff_hunks(&base_lines, &local_lines);
    let ih = diff_hunks(&base_lines, &incoming_lines);
    let mut out = Vec::new();
    let mut conflicts = Vec::new();
    let (mut li, mut ii, mut cursor) = (0usize, 0usize, 0usize);

    while li < lh.len() || ii < ih.len() {
        let take_local = match (lh.get(li), ih.get(ii)) {
            (Some(_), None) => true,
            (None, Some(_)) => false,
            (Some(a), Some(b)) if hunks_overlap(a, b) => {
                if a == b {
                    out.extend_from_slice(&base_lines[cursor..a.start]);
                    out.extend_from_slice(&a.lines);
                    cursor = a.end;
                    li += 1;
                    ii += 1;
                    continue;
                }
                let mut g_start = a.start.min(b.start);
                let mut g_end = a.end.max(b.end);
                let mut le = li + 1;
                let mut ie = ii + 1;
                loop {
                    let mut grew = false;
                    while le < lh.len() && lh[le].start <= g_end {
                        g_start = g_start.min(lh[le].start);
                        g_end = g_end.max(lh[le].end);
                        le += 1;
                        grew = true;
                    }
                    while ie < ih.len() && ih[ie].start <= g_end {
                        g_start = g_start.min(ih[ie].start);
                        g_end = g_end.max(ih[ie].end);
                        ie += 1;
                        grew = true;
                    }
                    if !grew {
                        break;
                    }
                }
                conflicts.push(format!(
                    "conflict in base lines {}..{}",
                    g_start + 1,
                    g_end.max(g_start + 1)
                ));
                cursor = g_end;
                li = le;
                ii = ie;
                continue;
            }
            (Some(a), Some(b)) => a.start < b.start || (a.start == b.start && a.end < b.end),
            (None, None) => break,
        };
        if take_local {
            let h = &lh[li];
            out.extend_from_slice(&base_lines[cursor..h.start]);
            out.extend_from_slice(&h.lines);
            cursor = h.end;
            li += 1;
        } else {
            let h = &ih[ii];
            out.extend_from_slice(&base_lines[cursor..h.start]);
            out.extend_from_slice(&h.lines);
            cursor = h.end;
            ii += 1;
        }
    }
    if !conflicts.is_empty() {
        return Err(conflicts);
    }
    out.extend_from_slice(&base_lines[cursor..]);
    Ok(out.concat())
}

fn check_no_symlinks(path: &Path) -> Result<()> {
    for anc in path.ancestors().filter(|p| !p.as_os_str().is_empty()) {
        if let Ok(meta) = fs::symlink_metadata(anc) {
            ensure!(
                !meta.is_symlink(),
                "refusing symbolic link {}",
                anc.display()
            );
        }
    }
    Ok(())
}

fn normalize_rel_path(path: &Path) -> Result<String> {
    let raw = path
        .to_str()
        .context("expected UTF-8 relative path")?
        .replace('\\', "/");
    let trimmed = raw.strip_prefix("./").unwrap_or(&raw);
    safe_path(trimmed)?;
    Ok(trimmed.to_owned())
}

fn check_dir_no_symlinks(dir: &Path) -> Result<()> {
    for entry in walkdir::WalkDir::new(dir).follow_links(false) {
        let e = entry?;
        ensure!(
            !e.file_type().is_symlink(),
            "refusing symbolic link {}",
            e.path().display()
        );
    }
    Ok(())
}

fn scoped_commands(affected_tasks: &[String], affected_cases: &[String]) -> Vec<String> {
    if affected_cases.is_empty() {
        return affected_tasks
            .iter()
            .map(|t| format!("Add a scenario with capability = \"{t}\""))
            .collect();
    }
    let mut cmds = Vec::new();
    for t in affected_tasks {
        cmds.push(format!(
            "linux-anything replay --baseline <ID> --build linux --case {t}"
        ));
        cmds.push(format!("linux-anything gate --scope {t}"));
    }
    cmds
}

#[allow(clippy::too_many_arguments)]
pub fn replace(
    plan: &Plan,
    state: &mut StateFile,
    task: &str,
    file: &Path,
    from: &Path,
    id_opt: Option<&str>,
    note: Option<&str>,
    preview: bool,
) -> Result<Value> {
    let task_ref = plan.task(task)?;
    let rel = normalize_rel_path(file)?;
    let explicit: &[String] = if task_ref.has_explicit_editable {
        &task_ref.editable_boundaries
    } else {
        &[]
    };
    crate::qualify::guard::enforce_editable_boundary(Path::new("."), &rel, explicit)?;
    let target_path = PathBuf::from(&rel);
    check_no_symlinks(&target_path)?;
    let incoming_bytes = read(from, MAX)?;
    let incoming_text = std::str::from_utf8(&incoming_bytes)
        .with_context(|| format!("expected UTF-8 text in {}", from.display()))?;
    let current_bytes = if target_path.try_exists()? {
        read(&target_path, MAX)?
    } else {
        Vec::new()
    };
    let current_text = std::str::from_utf8(&current_bytes)
        .with_context(|| format!("expected UTF-8 text in {rel}"))?;
    let mut preserved_local_edits = false;
    let final_bytes = if let Some(prev) = state
        .changes
        .iter()
        .rev()
        .find(|c| c.file == rel && !c.rolled_back)
    {
        let prev_after_bytes = read(Path::new(&prev.after_blob), MAX)?;
        if current_bytes != prev_after_bytes {
            let prev_after_text = std::str::from_utf8(&prev_after_bytes)
                .context("previous change snapshot is not UTF-8")?;
            match merge_three_way(prev_after_text, current_text, incoming_text) {
                Ok(merged) => {
                    preserved_local_edits = true;
                    merged.into_bytes()
                }
                Err(conflicts) => {
                    bail!(
                        "merge conflict applying change to {rel}: {}",
                        conflicts.join("; ")
                    );
                }
            }
        } else {
            incoming_bytes
        }
    } else {
        incoming_bytes
    };
    let change_id = match id_opt {
        Some(raw) => {
            model::id(raw)?;
            ensure!(
                !state.changes.iter().any(|c| c.id == raw),
                "change ID already exists: {raw}"
            );
            raw.to_owned()
        }
        None => {
            let mut n = state.changes.len() + 1;
            loop {
                let candidate = format!("chg-{task}-{n:03}");
                if !state.changes.iter().any(|c| c.id == candidate) {
                    break candidate;
                }
                n += 1;
            }
        }
    };
    let (affected_tasks, affected_cases) = plan.affected(task);
    let verify_commands = scoped_commands(&affected_tasks, &affected_cases);
    let before_sha256 = digest(&current_bytes);
    let after_sha256 = digest(&final_bytes);
    if preview {
        return Ok(json!({
            "status": "preview",
            "id": change_id,
            "task": task,
            "file": rel,
            "preview": true,
            "preserved_local_edits": preserved_local_edits,
            "before_sha256": before_sha256,
            "after_sha256": after_sha256,
            "affected_tasks": affected_tasks,
            "affected_cases": affected_cases,
            "verify_commands": verify_commands,
            "merged_preview": String::from_utf8_lossy(&final_bytes),
        }));
    }
    let before_blob = format!(".linux-anything/changes/{change_id}/before");
    let after_blob = format!(".linux-anything/changes/{change_id}/after");
    fs::create_dir_all(format!(".linux-anything/changes/{change_id}"))?;
    storage::write(Path::new(&before_blob), &current_bytes, true)?;
    storage::write(Path::new(&after_blob), &final_bytes, true)?;
    if let Some(parent) = target_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    storage::write(&target_path, &final_bytes, true)?;
    state.changes.push(ChangeRecord {
        id: change_id.clone(),
        task: task.to_owned(),
        file: rel.clone(),
        before_sha256: before_sha256.clone(),
        after_sha256: after_sha256.clone(),
        before_blob,
        after_blob,
        note: note.map(ToOwned::to_owned),
        rolled_back: false,
        affected_tasks: affected_tasks.clone(),
        affected_cases: affected_cases.clone(),
    });
    state.claimed.insert(task.to_owned());
    Ok(json!({
        "status": "applied",
        "id": change_id,
        "task": task,
        "file": rel,
        "preview": false,
        "preserved_local_edits": preserved_local_edits,
        "before_sha256": before_sha256,
        "after_sha256": after_sha256,
        "affected_tasks": affected_tasks,
        "affected_cases": affected_cases,
        "verify_commands": verify_commands,
    }))
}

pub fn rollback(
    plan: &Plan,
    state: &mut StateFile,
    change_id: Option<&str>,
    task_filter: Option<&str>,
    force: bool,
) -> Result<Value> {
    let idx = if let Some(cid) = change_id {
        let pos = state
            .changes
            .iter()
            .position(|c| c.id == cid)
            .with_context(|| format!("unknown change {cid}"))?;
        ensure!(
            !state.changes[pos].rolled_back,
            "change already rolled back: {cid}"
        );
        pos
    } else {
        state
            .changes
            .iter()
            .rposition(|c| !c.rolled_back && task_filter.is_none_or(|t| c.task == t))
            .context("no active change to roll back")?
    };
    let rec = state.changes[idx].clone();
    let target_path = PathBuf::from(&rec.file);
    check_no_symlinks(&target_path)?;
    let before_bytes = read(Path::new(&rec.before_blob), MAX)?;
    let after_bytes = read(Path::new(&rec.after_blob), MAX)?;
    let current_bytes = if target_path.try_exists()? {
        read(&target_path, MAX)?
    } else {
        Vec::new()
    };
    let mut preserved_local_edits = false;
    let restored = if current_bytes == after_bytes || force {
        before_bytes
    } else {
        let after_text =
            std::str::from_utf8(&after_bytes).context("saved after snapshot is not UTF-8")?;
        let current_text = std::str::from_utf8(&current_bytes)
            .with_context(|| format!("{} is not UTF-8", rec.file))?;
        let before_text =
            std::str::from_utf8(&before_bytes).context("saved before snapshot is not UTF-8")?;
        match merge_three_way(after_text, current_text, before_text) {
            Ok(merged) => {
                preserved_local_edits = true;
                merged.into_bytes()
            }
            Err(conflicts) => {
                bail!(
                    "rollback conflict on {}: {} (use --force to discard local edits)",
                    rec.file,
                    conflicts.join("; ")
                );
            }
        }
    };
    if let Some(parent) = target_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    storage::write(&target_path, &restored, true)?;
    state.changes[idx].rolled_back = true;
    state.claimed.insert(rec.task.clone());
    let (affected_tasks, affected_cases) = if plan.tasks.iter().any(|t| t.id == rec.task) {
        plan.affected(&rec.task)
    } else {
        (rec.affected_tasks.clone(), rec.affected_cases.clone())
    };
    Ok(json!({
        "status": "rolled_back",
        "id": rec.id,
        "task": rec.task,
        "file": rec.file,
        "preserved_local_edits": preserved_local_edits,
        "affected_tasks": affected_tasks,
        "affected_cases": affected_cases,
        "verify_commands": scoped_commands(&affected_tasks, &affected_cases),
    }))
}

pub fn retire(plan: &Plan, state: &mut StateFile, name: &str, remove: bool) -> Result<Value> {
    let raw_path = if name == "runtime" {
        plan.compat
            .runtime
            .as_deref()
            .context("no [compat].runtime declared in migration.toml")?
    } else {
        plan.compat
            .components
            .get(name)
            .map(String::as_str)
            .with_context(|| format!("unknown compatibility component: {name}"))?
    };
    let rel = normalize_rel_path(Path::new(raw_path))?;
    let path = PathBuf::from(&rel);
    check_no_symlinks(&path)?;
    let mut removed = false;
    if path.try_exists()? {
        if !remove {
            bail!(
                "compatibility component {name} still exists at {rel}; remove it or pass --remove"
            );
        }
        let meta = fs::symlink_metadata(&path)?;
        if meta.is_dir() {
            check_dir_no_symlinks(&path)?;
            fs::remove_dir_all(&path)?;
        } else {
            fs::remove_file(&path)?;
        }
        removed = true;
    }
    ensure!(
        !path.try_exists()?,
        "compatibility component {name} still exists at {rel}"
    );
    state.retired_compat.insert(name.to_owned());
    Ok(json!({
        "status": "retired",
        "name": name,
        "path": rel,
        "removed": removed,
    }))
}

pub fn compat_status(plan: &Plan, state: &StateFile) -> Vec<Value> {
    let mut out = Vec::new();
    if let Some(ref rt) = plan.compat.runtime {
        let present = Path::new(rt).exists();
        out.push(json!({
            "name": "runtime",
            "path": rt,
            "present": present,
            "retired": state.retired_compat.contains("runtime"),
        }));
    }
    for (name, p) in &plan.compat.components {
        let present = Path::new(p).exists();
        out.push(json!({
            "name": name,
            "path": p,
            "present": present,
            "retired": state.retired_compat.contains(name),
        }));
    }
    out
}

pub fn remaining_compat_paths(plan: &Plan) -> Vec<String> {
    let mut remaining = Vec::new();
    if let Some(ref rt) = plan.compat.runtime
        && Path::new(rt).exists()
    {
        remaining.push(format!("runtime ({rt})"));
    }
    for (name, p) in &plan.compat.components {
        if Path::new(p).exists() {
            remaining.push(format!("{name} ({p})"));
        }
    }
    remaining
}

pub fn extract_fallbacks(e: &Evidence) -> BTreeMap<String, FallbackRecord> {
    let mut calls_by_cap: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for c in &e.cases {
        calls_by_cap.entry(c.capability.clone()).or_default();
        if let Some(obs_list) = e.observations.get(&c.id) {
            for obs in obs_list {
                for line in &obs.fallbacks {
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    if let Some((prefix, _detail)) = trimmed.split_once(':')
                        && model::id(prefix).is_ok()
                    {
                        calls_by_cap
                            .entry(prefix.to_owned())
                            .or_default()
                            .push(trimmed.to_owned());
                    } else {
                        calls_by_cap
                            .entry(c.capability.clone())
                            .or_default()
                            .push(trimmed.to_owned());
                    }
                }
            }
        }
    }
    calls_by_cap
        .into_iter()
        .map(|(cap, calls)| {
            let count = calls.len();
            let status = if count == 0 { "native" } else { "fallback" };
            (
                cap,
                FallbackRecord {
                    calls,
                    count,
                    run: e.id.clone(),
                    status: status.to_owned(),
                },
            )
        })
        .collect()
}

pub fn ledger(plan: &Plan, state: &StateFile, run_override: Option<&str>) -> Result<Value> {
    let mut map = state.fallbacks.clone();
    if let Some(run_id) = run_override {
        let e = storage::load(run_id)?;
        map = extract_fallbacks(&e);
    } else if let Ok(last_id) = storage::last()
        && let Ok(e) = storage::load(&last_id)
    {
        for (cap, rec) in extract_fallbacks(&e) {
            map.entry(cap).or_insert(rec);
        }
    }
    let mut capabilities = Vec::new();
    let mut total_fallbacks = 0usize;
    for t in &plan.tasks {
        let domain = resolve_domain(&t.id, None, &t.rules)
            .ok()
            .flatten()
            .map(BoundaryDomain::as_str);
        let fb = map.get(&t.id);
        let fallback_count = fb.map_or(0, |f| f.count);
        let fallback_calls = fb.map(|f| f.calls.clone()).unwrap_or_default();
        let fallback_run = fb.map(|f| f.run.clone());
        let status = fb.map_or("unmeasured", |f| f.status.as_str());
        let active_changes = state
            .changes
            .iter()
            .filter(|c| c.task == t.id && !c.rolled_back)
            .count();
        total_fallbacks += fallback_count;
        capabilities.push(json!({
            "task": t.id,
            "state": t.state,
            "domain": domain,
            "fallback_count": fallback_count,
            "fallback_calls": fallback_calls,
            "fallback_run": fallback_run,
            "status": status,
            "active_changes": active_changes,
        }));
    }
    for (cap, fb) in &map {
        if !plan.tasks.iter().any(|t| &t.id == cap) {
            total_fallbacks += fb.count;
            capabilities.push(json!({
                "task": cap,
                "state": "untracked",
                "domain": resolve_domain(cap, None, &Map::new()).ok().flatten().map(BoundaryDomain::as_str),
                "fallback_count": fb.count,
                "fallback_calls": fb.calls,
                "fallback_run": fb.run,
                "status": fb.status,
                "active_changes": 0,
            }));
        }
    }
    let compat_components = compat_status(plan, state);
    let remaining_compat = remaining_compat_paths(plan);
    let stub_findings = crate::qualify::stubs::scan_project(Path::new(".")).unwrap_or_default();
    let stub_count = stub_findings.len();
    let unverified_boundaries: Vec<Value> = plan
        .tasks
        .iter()
        .filter_map(|t| {
            let domain = resolve_domain(&t.id, None, &t.rules).ok().flatten()?;
            if matches!(
                domain,
                BoundaryDomain::Desktop
                    | BoundaryDomain::WebView
                    | BoundaryDomain::PluginHost
                    | BoundaryDomain::Graphics
            ) && t.state != "verified"
            {
                Some(json!({
                    "task": t.id,
                    "domain": domain.as_str(),
                    "state": t.state,
                }))
            } else {
                None
            }
        })
        .collect();
    let release_ready = total_fallbacks == 0
        && remaining_compat.is_empty()
        && stub_count == 0
        && unverified_boundaries.is_empty()
        && !plan.tasks.is_empty()
        && plan.tasks.iter().all(|t| t.state == "verified");
    Ok(json!({
        "capabilities": capabilities,
        "total_fallbacks": total_fallbacks,
        "compat_components": compat_components,
        "remaining_compat": remaining_compat,
        "stub_count": stub_count,
        "stub_findings": stub_findings,
        "unverified_boundaries": unverified_boundaries,
        "changes": state.changes,
        "release_ready": release_ready,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn three_way_merge_preserves_local_edits() {
        let base = "line1\nline2\nline3\nline4\n";
        let local = "line1\nlocal_edit\nline3\nline4\n";
        let incoming = "line1\nline2\nline3\nincoming_edit\n";
        let merged = merge_three_way(base, local, incoming).unwrap();
        assert_eq!(merged, "line1\nlocal_edit\nline3\nincoming_edit\n");
    }

    #[test]
    fn three_way_merge_deduplicates_identical_edits() {
        let base = "a\nb\nc\n";
        let local = "a\nB\nc\n";
        let incoming = "a\nB\nc\n";
        let merged = merge_three_way(base, local, incoming).unwrap();
        assert_eq!(merged, "a\nB\nc\n");
    }

    #[test]
    fn three_way_merge_rejects_overlapping_conflict() {
        let base = "a\nb\nc\n";
        let local = "a\nLOCAL\nc\n";
        let incoming = "a\nINCOMING\nc\n";
        let err = merge_three_way(base, local, incoming).unwrap_err();
        assert!(!err.is_empty());
    }

    #[test]
    fn three_way_merge_supports_reverse_rollback_with_local_edit() {
        let before = "old_impl\nshared\nfooter\n";
        let after = "new_impl\nshared\nfooter\n";
        let current = "new_impl\nshared\nlocal_footer\n";
        let restored = merge_three_way(after, current, before).unwrap();
        assert_eq!(restored, "old_impl\nshared\nlocal_footer\n");
    }

    #[test]
    fn domain_resolution_covers_all_nine_boundaries() {
        for (name, expected) in [
            ("configuration", BoundaryDomain::Configuration),
            ("settings", BoundaryDomain::Configuration),
            ("services", BoundaryDomain::Services),
            ("ipc", BoundaryDomain::Ipc),
            ("networking", BoundaryDomain::Networking),
            ("desktop", BoundaryDomain::Desktop),
            ("media", BoundaryDomain::Media),
            ("webview", BoundaryDomain::WebView),
            ("cef", BoundaryDomain::WebView),
            ("plugin-host", BoundaryDomain::PluginHost),
            ("pext", BoundaryDomain::PluginHost),
            ("graphics", BoundaryDomain::Graphics),
            ("d3d11", BoundaryDomain::Graphics),
            ("vulkan", BoundaryDomain::Graphics),
        ] {
            let resolved = resolve_domain(name, None, &Map::new()).unwrap();
            assert_eq!(resolved, Some(expected));
        }
        let mut web_rules = Map::new();
        web_rules.insert("win.webview".into(), "1".into());
        assert_eq!(
            resolve_domain("custom-web", None, &web_rules).unwrap(),
            Some(BoundaryDomain::WebView)
        );
        let mut plug_rules = Map::new();
        plug_rules.insert("win.plugin_host".into(), "1".into());
        assert_eq!(
            resolve_domain("custom-plug", None, &plug_rules).unwrap(),
            Some(BoundaryDomain::PluginHost)
        );
        let mut gfx_rules = Map::new();
        gfx_rules.insert("win.graphics_managed".into(), "1".into());
        assert_eq!(
            resolve_domain("custom-gfx", None, &gfx_rules).unwrap(),
            Some(BoundaryDomain::Graphics)
        );
        let mut suite_rules = Map::new();
        suite_rules.insert("win.winforms_suite".into(), "1".into());
        assert_eq!(
            resolve_domain("custom-ui", None, &suite_rules).unwrap(),
            Some(BoundaryDomain::Desktop)
        );
        assert!(resolve_domain("custom", Some("invalid-domain"), &Map::new()).is_err());
    }
}
