#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#define MAX_ARGS 8
#define MAX_DB 16384
#define MAX_ENTRIES 64
#define MAX_KEY 64
#define MAX_VAL 128

static char g_args[MAX_ARGS][256];
static int g_argc;
static char g_db_buf[MAX_DB];
static char g_out_buf[MAX_DB];
static char g_keys[MAX_ENTRIES][MAX_KEY];
static char g_vals[MAX_ENTRIES][MAX_VAL];
static int g_count;
static char g_tmp_path[300];
static char g_reg_subkey[256];
static char g_cfg_buf[256];

static unsigned int kv_len(const char *s) {
    unsigned int n = 0;
    while (s[n] != 0) n++;
    return n;
}

static int kv_eq(const char *a, const char *b) {
    unsigned int i = 0;
    while (a[i] != 0 && b[i] != 0) {
        if (a[i] != b[i]) return 0;
        i++;
    }
    return a[i] == b[i];
}

static void kv_copy(char *dst, const char *src, unsigned int cap) {
    unsigned int i = 0;
    while (src[i] != 0 && i + 1 < cap) {
        dst[i] = src[i];
        i++;
    }
    dst[i] = 0;
}

static void kv_append(char *dst, unsigned int *pos, unsigned int cap, const char *src) {
    unsigned int i = 0;
    while (src[i] != 0 && (*pos) + 1 < cap) {
        dst[(*pos)++] = src[i++];
    }
    dst[*pos] = 0;
}

static void kv_append_char(char *dst, unsigned int *pos, unsigned int cap, char ch) {
    if ((*pos) + 1 < cap) {
        dst[(*pos)++] = ch;
        dst[*pos] = 0;
    }
}

static void kv_u32_dec(unsigned int v, char *out) {
    char tmp[16];
    unsigned int n = 0;
    if (v == 0) {
        out[0] = '0';
        out[1] = 0;
        return;
    }
    while (v > 0) {
        tmp[n++] = (char)('0' + (v % 10));
        v /= 10;
    }
    for (unsigned int i = 0; i < n; i++) {
        out[i] = tmp[n - 1 - i];
    }
    out[n] = 0;
}

static void kv_u32_hex(unsigned int v, char *out) {
    const char *hx = "0123456789abcdef";
    for (int i = 0; i < 8; i++) {
        unsigned int shift = (unsigned int)((7 - i) * 4);
        out[i] = hx[(v >> shift) & 0xFU];
    }
    out[8] = 0;
}

static unsigned int kv_fnv(const char *buf, unsigned int len) {
    unsigned int h = 2166136261U;
    for (unsigned int i = 0; i < len; i++) {
        h ^= (unsigned char)buf[i];
        h *= 16777619U;
    }
    return h;
}

static void write_stream(DWORD std_id, const char *s) {
    DWORD written = 0;
    HANDLE h = GetStdHandle(std_id);
    WriteFile(h, s, kv_len(s), &written, NULL);
}

static void out_str(const char *s) {
    write_stream(STD_OUTPUT_HANDLE, s);
}

static void err_str(const char *s) {
    write_stream(STD_ERROR_HANDLE, s);
}

static void parse_cmdline(void) {
    const char *p = GetCommandLineA();
    g_argc = 0;
    while (*p != 0 && g_argc < MAX_ARGS) {
        while (*p == ' ' || *p == '\t') p++;
        if (*p == 0) break;
        int quoted = 0;
        unsigned int pos = 0;
        if (*p == '"') {
            quoted = 1;
            p++;
        }
        while (*p != 0) {
            if (quoted && *p == '"') {
                p++;
                break;
            }
            if (!quoted && (*p == ' ' || *p == '\t')) {
                break;
            }
            if (pos + 1 < 256) {
                g_args[g_argc][pos++] = *p;
            }
            p++;
        }
        g_args[g_argc][pos] = 0;
        g_argc++;
    }
}

static int read_all_file(const char *path, char *buf, unsigned int cap, unsigned int *out_len) {
    HANDLE h = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    unsigned int total = 0;
    for (;;) {
        DWORD got = 0;
        if (total + 1 >= cap) {
            CloseHandle(h);
            return -1;
        }
        if (!ReadFile(h, buf + total, cap - 1 - total, &got, NULL)) {
            CloseHandle(h);
            return -1;
        }
        if (got == 0) break;
        total += got;
    }
    buf[total] = 0;
    *out_len = total;
    CloseHandle(h);
    return 1;
}

static int write_db_atomic(const char *path, const char *body, unsigned int body_len) {
    char hex[12];
    unsigned int pos = 0;
    unsigned int sum = kv_fnv(body, body_len);
    kv_u32_hex(sum, hex);
    g_out_buf[0] = 0;
    kv_append(g_out_buf, &pos, MAX_DB, "KVV1 ");
    kv_append(g_out_buf, &pos, MAX_DB, hex);
    kv_append_char(g_out_buf, &pos, MAX_DB, '\n');
    for (unsigned int i = 0; i < body_len && pos + 1 < MAX_DB; i++) {
        g_out_buf[pos++] = body[i];
    }
    g_out_buf[pos] = 0;

    unsigned int tp = 0;
    g_tmp_path[0] = 0;
    kv_append(g_tmp_path, &tp, sizeof(g_tmp_path), path);
    kv_append(g_tmp_path, &tp, sizeof(g_tmp_path), ".tmp");

    HANDLE h = CreateFileA(g_tmp_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    DWORD written = 0;
    BOOL ok = WriteFile(h, g_out_buf, pos, &written, NULL);
    FlushFileBuffers(h);
    CloseHandle(h);
    if (!ok || written != pos) {
        DeleteFileA(g_tmp_path);
        return 0;
    }
    if (!MoveFileExA(g_tmp_path, path, MOVEFILE_REPLACE_EXISTING)) {
        DeleteFileA(g_tmp_path);
        return 0;
    }
    return 1;
}

static int load_db(const char *path, unsigned int *out_sum) {
    unsigned int total = 0;
    int rc = read_all_file(path, g_db_buf, MAX_DB, &total);
    if (rc == 0) return 2;
    if (rc < 0 || total < 14) return 4;
    if (g_db_buf[0] != 'K' || g_db_buf[1] != 'V' || g_db_buf[2] != 'V' || g_db_buf[3] != '1' || g_db_buf[4] != ' ' || g_db_buf[13] != '\n') {
        return 4;
    }
    char stored[12];
    for (int i = 0; i < 8; i++) stored[i] = g_db_buf[5 + i];
    stored[8] = 0;
    const char *body = g_db_buf + 14;
    unsigned int body_len = total - 14;
    unsigned int calc = kv_fnv(body, body_len);
    char calc_hex[12];
    kv_u32_hex(calc, calc_hex);
    if (!kv_eq(stored, calc_hex)) return 4;
    if (out_sum) *out_sum = calc;

    g_count = 0;
    unsigned int i = 0;
    while (i < body_len) {
        unsigned int ks = i;
        while (i < body_len && body[i] != '=' && body[i] != '\n') i++;
        if (i >= body_len || body[i] != '=') return 4;
        unsigned int ke = i;
        i++;
        unsigned int vs = i;
        while (i < body_len && body[i] != '\n') i++;
        unsigned int ve = i;
        if (i < body_len && body[i] == '\n') i++;
        if (g_count < MAX_ENTRIES) {
            unsigned int kp = 0;
            for (unsigned int j = ks; j < ke && kp + 1 < MAX_KEY; j++) g_keys[g_count][kp++] = body[j];
            g_keys[g_count][kp] = 0;
            unsigned int vp = 0;
            for (unsigned int j = vs; j < ve && vp + 1 < MAX_VAL; j++) g_vals[g_count][vp++] = body[j];
            g_vals[g_count][vp] = 0;
            g_count++;
        }
    }
    return 0;
}

static int save_entries(const char *path) {
    char *body = (char *)HeapAlloc(GetProcessHeap(), 0, MAX_DB);
    if (!body) return 0;
    unsigned int pos = 0;
    body[0] = 0;
    for (int i = 0; i < g_count; i++) {
        kv_append(body, &pos, MAX_DB, g_keys[i]);
        kv_append_char(body, &pos, MAX_DB, '=');
        kv_append(body, &pos, MAX_DB, g_vals[i]);
        kv_append_char(body, &pos, MAX_DB, '\n');
    }
    int ok = write_db_atomic(path, body, pos);
    HeapFree(GetProcessHeap(), 0, body);
    return ok;
}

static void get_reg_subkey(void) {
    DWORD n = GetEnvironmentVariableA("KVVAULT_REG_KEY", g_reg_subkey, sizeof(g_reg_subkey));
    if (n == 0 || n >= sizeof(g_reg_subkey)) {
        kv_copy(g_reg_subkey, "Software\\LinuxAnythingRecomp", sizeof(g_reg_subkey));
    }
}

void win_main(void) {
    parse_cmdline();
    if (g_argc < 2) {
        err_str("usage: kvvault <cmd> ...\n");
        ExitProcess(1);
    }
    const char *cmd = g_args[1];

    if (kv_eq(cmd, "init")) {
        if (g_argc != 3) { err_str("usage: init <db>\n"); ExitProcess(1); }
        if (!write_db_atomic(g_args[2], "", 0)) { err_str("write failed\n"); ExitProcess(2); }
        out_str("ok init\n");
        ExitProcess(0);
    }
    if (kv_eq(cmd, "set")) {
        if (g_argc != 5) { err_str("usage: set <db> <key> <val>\n"); ExitProcess(1); }
        int rc = load_db(g_args[2], NULL);
        if (rc != 0) {
            err_str(rc == 2 ? "missing db\n" : "corrupt db\n");
            ExitProcess((UINT)rc);
        }
        int found = -1;
        for (int i = 0; i < g_count; i++) {
            if (kv_eq(g_keys[i], g_args[3])) { found = i; break; }
        }
        if (found >= 0) {
            kv_copy(g_vals[found], g_args[4], MAX_VAL);
        } else if (g_count < MAX_ENTRIES) {
            kv_copy(g_keys[g_count], g_args[3], MAX_KEY);
            kv_copy(g_vals[g_count], g_args[4], MAX_VAL);
            g_count++;
        } else {
            err_str("db full\n");
            ExitProcess(1);
        }
        if (!save_entries(g_args[2])) { err_str("write failed\n"); ExitProcess(2); }
        out_str("ok set ");
        out_str(g_args[3]);
        out_str("\n");
        ExitProcess(0);
    }
    if (kv_eq(cmd, "get")) {
        if (g_argc != 4) { err_str("usage: get <db> <key>\n"); ExitProcess(1); }
        int rc = load_db(g_args[2], NULL);
        if (rc != 0) {
            err_str(rc == 2 ? "missing db\n" : "corrupt db\n");
            ExitProcess((UINT)rc);
        }
        for (int i = 0; i < g_count; i++) {
            if (kv_eq(g_keys[i], g_args[3])) {
                out_str(g_vals[i]);
                out_str("\n");
                ExitProcess(0);
            }
        }
        err_str("missing key\n");
        ExitProcess(3);
    }
    if (kv_eq(cmd, "del")) {
        if (g_argc != 4) { err_str("usage: del <db> <key>\n"); ExitProcess(1); }
        int rc = load_db(g_args[2], NULL);
        if (rc != 0) {
            err_str(rc == 2 ? "missing db\n" : "corrupt db\n");
            ExitProcess((UINT)rc);
        }
        int found = -1;
        for (int i = 0; i < g_count; i++) {
            if (kv_eq(g_keys[i], g_args[3])) { found = i; break; }
        }
        if (found < 0) { err_str("missing key\n"); ExitProcess(3); }
        for (int i = found; i + 1 < g_count; i++) {
            kv_copy(g_keys[i], g_keys[i + 1], MAX_KEY);
            kv_copy(g_vals[i], g_vals[i + 1], MAX_VAL);
        }
        g_count--;
        if (!save_entries(g_args[2])) { err_str("write failed\n"); ExitProcess(2); }
        out_str("ok del ");
        out_str(g_args[3]);
        out_str("\n");
        ExitProcess(0);
    }
    if (kv_eq(cmd, "count")) {
        if (g_argc != 3) { err_str("usage: count <db>\n"); ExitProcess(1); }
        int rc = load_db(g_args[2], NULL);
        if (rc != 0) {
            err_str(rc == 2 ? "missing db\n" : "corrupt db\n");
            ExitProcess((UINT)rc);
        }
        char num[16];
        kv_u32_dec((unsigned int)g_count, num);
        out_str(num);
        out_str("\n");
        ExitProcess(0);
    }
    if (kv_eq(cmd, "list")) {
        if (g_argc != 3) { err_str("usage: list <db>\n"); ExitProcess(1); }
        int rc = load_db(g_args[2], NULL);
        if (rc != 0) {
            err_str(rc == 2 ? "missing db\n" : "corrupt db\n");
            ExitProcess((UINT)rc);
        }
        char num[16];
        kv_u32_dec((unsigned int)g_count, num);
        out_str("v2:");
        out_str(num);
        out_str("\n");
        for (int i = 0; i < g_count; i++) {
            out_str(g_keys[i]);
            out_str("=");
            out_str(g_vals[i]);
            out_str("\n");
        }
        ExitProcess(0);
    }
    if (kv_eq(cmd, "checksum")) {
        if (g_argc != 3) { err_str("usage: checksum <db>\n"); ExitProcess(1); }
        unsigned int sum = 0;
        int rc = load_db(g_args[2], &sum);
        if (rc != 0) {
            err_str(rc == 2 ? "missing db\n" : "corrupt db\n");
            ExitProcess((UINT)rc);
        }
        char hex[12];
        kv_u32_hex(sum, hex);
        out_str(hex);
        out_str("\n");
        ExitProcess(0);
    }
    if (kv_eq(cmd, "cfg-set")) {
        if (g_argc != 4) { err_str("usage: cfg-set <k> <v>\n"); ExitProcess(1); }
        get_reg_subkey();
        HKEY hkey = NULL;
        DWORD disp = 0;
        LONG st = RegCreateKeyExA(HKEY_CURRENT_USER, g_reg_subkey, 0, NULL, 0, KEY_WRITE, NULL, &hkey, &disp);
        if (st != ERROR_SUCCESS) { err_str("reg create failed\n"); ExitProcess(2); }
        DWORD sz = kv_len(g_args[3]);
        st = RegSetValueExA(hkey, g_args[2], 0, REG_SZ, (const BYTE *)g_args[3], sz);
        RegCloseKey(hkey);
        if (st != ERROR_SUCCESS) { err_str("reg set failed\n"); ExitProcess(2); }
        out_str("ok cfg-set ");
        out_str(g_args[2]);
        out_str("\n");
        ExitProcess(0);
    }
    if (kv_eq(cmd, "cfg-get")) {
        if (g_argc != 3) { err_str("usage: cfg-get <k>\n"); ExitProcess(1); }
        get_reg_subkey();
        HKEY hkey = NULL;
        LONG st = RegOpenKeyExA(HKEY_CURRENT_USER, g_reg_subkey, 0, KEY_READ, &hkey);
        if (st != ERROR_SUCCESS) { err_str("missing cfg\n"); ExitProcess(3); }
        DWORD sz = sizeof(g_cfg_buf) - 1;
        DWORD tp = 0;
        st = RegQueryValueExA(hkey, g_args[2], NULL, &tp, (BYTE *)g_cfg_buf, &sz);
        RegCloseKey(hkey);
        if (st != ERROR_SUCCESS) { err_str("missing cfg\n"); ExitProcess(3); }
        g_cfg_buf[sz] = 0;
        out_str(g_cfg_buf);
        out_str("\n");
        ExitProcess(0);
    }
    err_str("unknown command\n");
    ExitProcess(1);
}
