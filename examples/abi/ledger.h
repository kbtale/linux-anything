#ifndef LEDGER_H
#define LEDGER_H
#include <stdint.h>

struct LedgerRecord {
#ifdef BROKEN_ABI_LONG
    long cents;
#else
    int64_t cents;
#endif
    int32_t count;
    int32_t flags;
};

int64_t ledger_total(const struct LedgerRecord *r);

#endif
