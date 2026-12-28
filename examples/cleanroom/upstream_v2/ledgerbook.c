#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#endif

static const char *INTERNAL_MARKER = "PROPRIETARY_INTERNAL_LEDGER_TAG_9481";

#define MAX_TX 256
#define MAX_CAT 64

typedef struct {
    char cat[64];
    long cents;
    char memo[128];
} Tx;

static Tx g_tx[MAX_TX];
static int g_ntx;

static int parse_cents(const char *s, long *out) {
    char *end = NULL;
    if (!s || !s[0]) return 0;
    long v = strtol(s, &end, 10);
    if (end == s || *end != '\0') return 0;
    *out = v;
    return 1;
}

static int load_ledger(const char *path) {
    FILE *fp = fopen(path, "rb");
    if (!fp) return 3;
    char line[512];
    g_ntx = 0;
    if (!fgets(line, sizeof(line), fp)) {
        fclose(fp);
        return 4;
    }
    if (strncmp(line, "LEDGER-V1", 9) != 0 && strncmp(line, "LEDGER-V2", 9) != 0) {
        fclose(fp);
        return 4;
    }
    while (fgets(line, sizeof(line), fp)) {
        size_t len = strlen(line);
        while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r')) {
            line[--len] = '\0';
        }
        if (len == 0) continue;
        char *t1 = strchr(line, '\t');
        if (!t1) { fclose(fp); return 4; }
        *t1 = '\0';
        char *t2 = strchr(t1 + 1, '\t');
        if (!t2) { fclose(fp); return 4; }
        *t2 = '\0';
        long cents = 0;
        if (!parse_cents(t1 + 1, &cents) || line[0] == '\0') {
            fclose(fp);
            return 4;
        }
        if (g_ntx < MAX_TX) {
            snprintf(g_tx[g_ntx].cat, sizeof(g_tx[g_ntx].cat), "%s", line);
            g_tx[g_ntx].cents = cents;
            snprintf(g_tx[g_ntx].memo, sizeof(g_tx[g_ntx].memo), "%s", t2 + 1);
            g_ntx++;
        }
    }
    fclose(fp);
    return 0;
}

static int save_ledger(const char *path) {
    FILE *fp = fopen(path, "wb");
    if (!fp) return 0;
    fprintf(fp, "LEDGER-V2\n");
    for (int i = 0; i < g_ntx; i++) {
        fprintf(fp, "%s\t%ld\t%s\n", g_tx[i].cat, g_tx[i].cents, g_tx[i].memo);
    }
    fclose(fp);
    return 1;
}

static int cmp_str(const void *a, const void *b) {
    return strcmp((const char *)a, (const char *)b);
}

int main(int argc, char **argv) {
#ifdef _WIN32
    _setmode(_fileno(stdout), _O_BINARY);
    _setmode(_fileno(stderr), _O_BINARY);
#endif
    if (argc < 2) {
        fprintf(stderr, "usage: ledgerbook <cmd> ...\n");
        return 1;
    }
    const char *cmd = argv[1];
    if (strcmp(cmd, "__internal_tag") == 0) {
        printf("%s\n", INTERNAL_MARKER);
        return 0;
    }
    if (strcmp(cmd, "init") == 0 && argc == 3) {
        g_ntx = 0;
        if (!save_ledger(argv[2])) { fprintf(stderr, "write failed\n"); return 3; }
        printf("ok init\n");
        return 0;
    }
    if (strcmp(cmd, "add") == 0 && argc == 6) {
        int rc = load_ledger(argv[2]);
        if (rc != 0) { fprintf(stderr, rc == 3 ? "missing ledger\n" : "corrupt ledger\n"); return rc; }
        long cents = 0;
        if (!parse_cents(argv[4], &cents)) { fprintf(stderr, "invalid amount\n"); return 2; }
        if (g_ntx >= MAX_TX) { fprintf(stderr, "ledger full\n"); return 2; }
        snprintf(g_tx[g_ntx].cat, sizeof(g_tx[g_ntx].cat), "%s", argv[3]);
        g_tx[g_ntx].cents = cents;
        snprintf(g_tx[g_ntx].memo, sizeof(g_tx[g_ntx].memo), "%s", argv[5]);
        g_ntx++;
        if (!save_ledger(argv[2])) { fprintf(stderr, "write failed\n"); return 3; }
        printf("ok add %d\n", g_ntx);
        return 0;
    }
    if (strcmp(cmd, "balance") == 0 && argc == 3) {
        int rc = load_ledger(argv[2]);
        if (rc != 0) { fprintf(stderr, rc == 3 ? "missing ledger\n" : "corrupt ledger\n"); return rc; }
        long sum = 0;
        for (int i = 0; i < g_ntx; i++) sum += g_tx[i].cents;
        printf("%ld\n", sum);
        return 0;
    }
    if (strcmp(cmd, "query") == 0 && argc == 4) {
        int rc = load_ledger(argv[2]);
        if (rc != 0) { fprintf(stderr, rc == 3 ? "missing ledger\n" : "corrupt ledger\n"); return rc; }
        long sum = 0;
        for (int i = 0; i < g_ntx; i++) {
            if (strcmp(g_tx[i].cat, argv[3]) == 0) {
                printf("%s\t%ld\t%s\n", g_tx[i].cat, g_tx[i].cents, g_tx[i].memo);
                sum += g_tx[i].cents;
            }
        }
        printf("subtotal=%ld\n", sum);
        return 0;
    }
    if (strcmp(cmd, "summary") == 0 && argc == 3) {
        int rc = load_ledger(argv[2]);
        if (rc != 0) { fprintf(stderr, rc == 3 ? "missing ledger\n" : "corrupt ledger\n"); return rc; }
        char cats[MAX_CAT][64];
        long sums[MAX_CAT];
        int nc = 0;
        for (int i = 0; i < g_ntx; i++) {
            int idx = -1;
            for (int j = 0; j < nc; j++) {
                if (strcmp(cats[j], g_tx[i].cat) == 0) { idx = j; break; }
            }
            if (idx < 0 && nc < MAX_CAT) {
                idx = nc++;
                snprintf(cats[idx], sizeof(cats[idx]), "%s", g_tx[i].cat);
                sums[idx] = 0;
            }
            if (idx >= 0) sums[idx] += g_tx[i].cents;
        }
        char sorted[MAX_CAT][64];
        for (int i = 0; i < nc; i++) snprintf(sorted[i], sizeof(sorted[i]), "%s", cats[i]);
        qsort(sorted, (size_t)nc, sizeof(sorted[0]), cmp_str);
        for (int i = 0; i < nc; i++) {
            for (int j = 0; j < nc; j++) {
                if (strcmp(sorted[i], cats[j]) == 0) {
                    printf("%s=%ld\n", cats[j], sums[j]);
                    break;
                }
            }
        }
        return 0;
    }
    if (strcmp(cmd, "top") == 0 && argc == 3) {
        int rc = load_ledger(argv[2]);
        if (rc != 0) { fprintf(stderr, rc == 3 ? "missing ledger\n" : "corrupt ledger\n"); return rc; }
        char cats[MAX_CAT][64];
        long sums[MAX_CAT];
        int nc = 0;
        for (int i = 0; i < g_ntx; i++) {
            int idx = -1;
            for (int j = 0; j < nc; j++) {
                if (strcmp(cats[j], g_tx[i].cat) == 0) { idx = j; break; }
            }
            if (idx < 0 && nc < MAX_CAT) {
                idx = nc++;
                snprintf(cats[idx], sizeof(cats[idx]), "%s", g_tx[i].cat);
                sums[idx] = 0;
            }
            if (idx >= 0) sums[idx] += g_tx[i].cents;
        }
        if (nc == 0) { printf("none=0\n"); return 0; }
        int best = 0;
        for (int i = 1; i < nc; i++) {
            if (sums[i] > sums[best] || (sums[i] == sums[best] && strcmp(cats[i], cats[best]) < 0)) {
                best = i;
            }
        }
        printf("%s=%ld\n", cats[best], sums[best]);
        return 0;
    }
    if (strcmp(cmd, "export") == 0 && argc == 3) {
        int rc = load_ledger(argv[2]);
        if (rc != 0) { fprintf(stderr, rc == 3 ? "missing ledger\n" : "corrupt ledger\n"); return rc; }
        printf("LEDGER-V2\n");
        for (int i = 0; i < g_ntx; i++) {
            printf("%s\t%ld\t%s\n", g_tx[i].cat, g_tx[i].cents, g_tx[i].memo);
        }
        return 0;
    }
    fprintf(stderr, "unknown command\n");
    return 1;
}
