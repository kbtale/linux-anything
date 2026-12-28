#include "ledger.h"
#include <stdint.h>

#ifdef USE_AUDIT_PLUGIN
#include <dlfcn.h>
static int load_audit_plugin(void) {
    void *h = dlopen("libaudit_plugin.so", RTLD_NOW);
    return h != 0;
}
#endif

#ifdef USE_WIN_AUDIT
#include <windows.h>
static void audit_record(void) {
    HKEY key = 0;
    RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\Ledger", 0, KEY_READ, &key);
}
#endif

int64_t ledger_total(const struct LedgerRecord *r) {
    if (!r || r->count < 0) {
        return -1;
    }
#ifdef USE_WIN_AUDIT
    audit_record();
#endif
#ifdef USE_AUDIT_PLUGIN
    if (!load_audit_plugin()) {
        return -2;
    }
#endif
    int64_t total = (int64_t)r->cents * (int64_t)r->count;
    if (r->flags & 1) {
        total += 50;
    }
    return total;
}
