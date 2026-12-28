#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

struct LedgerRecord {
    int64_t cents;
    int32_t count;
    int32_t flags;
};

static int64_t ledger_total(const struct LedgerRecord *r) {
    if (!r || r->count < 0) {
        return -1;
    }
    int64_t total = r->cents * (int64_t)r->count;
    if (r->flags & 1) {
        total += 50;
    }
    return total;
}

int main(int argc, char **argv) {
    if (argc != 4) {
        return 2;
    }
    struct LedgerRecord rec;
    rec.cents = strtoll(argv[1], 0, 10);
    rec.count = (int32_t)strtol(argv[2], 0, 10);
    rec.flags = (int32_t)strtol(argv[3], 0, 10);
    int64_t total = ledger_total(&rec);
    if (total < 0) {
        fputs("invalid", stderr);
        return 3;
    }
    printf("%lld", (long long)total);
    return 0;
}
