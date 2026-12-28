#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    char category[64];
    long amount_cents;
    char note[128];
} Record;

typedef struct {
    char category[64];
    long total;
} Bucket;

static Record records[256];
static int record_count;

static int parse_amount(const char *text, long *value) {
    char *stop = NULL;
    if (text == NULL || *text == '\0') return 0;
    long n = strtol(text, &stop, 10);
    if (stop == text || *stop != '\0') return 0;
    *value = n;
    return 1;
}

static int read_records(const char *filename) {
    FILE *stream = fopen(filename, "rb");
    if (!stream) return 3;
    char buf[512];
    record_count = 0;
    if (!fgets(buf, sizeof(buf), stream)) {
        fclose(stream);
        return 4;
    }
    if (strncmp(buf, "LEDGER-V1", 9) != 0 && strncmp(buf, "LEDGER-V2", 9) != 0) {
        fclose(stream);
        return 4;
    }
    while (fgets(buf, sizeof(buf), stream)) {
        size_t n = strlen(buf);
        while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r')) {
            buf[--n] = '\0';
        }
        if (n == 0) continue;
        char *sep1 = strchr(buf, '\t');
        if (!sep1) { fclose(stream); return 4; }
        *sep1 = '\0';
        char *sep2 = strchr(sep1 + 1, '\t');
        if (!sep2) { fclose(stream); return 4; }
        *sep2 = '\0';
        long amount = 0;
        if (buf[0] == '\0' || !parse_amount(sep1 + 1, &amount)) {
            fclose(stream);
            return 4;
        }
        if (record_count < 256) {
            snprintf(records[record_count].category, 64, "%s", buf);
            records[record_count].amount_cents = amount;
            snprintf(records[record_count].note, 128, "%s", sep2 + 1);
            record_count++;
        }
    }
    fclose(stream);
    return 0;
}

static int write_records(const char *filename) {
    FILE *stream = fopen(filename, "wb");
    if (!stream) return 0;
    fprintf(stream, "LEDGER-V2\n");
    for (int i = 0; i < record_count; i++) {
        fprintf(stream, "%s\t%ld\t%s\n", records[i].category, records[i].amount_cents, records[i].note);
    }
    fclose(stream);
    return 1;
}

static int bucket_cmp(const void *lhs, const void *rhs) {
    return strcmp(((const Bucket *)lhs)->category, ((const Bucket *)rhs)->category);
}

static int collect_buckets(Bucket *buckets) {
    int count = 0;
    for (int i = 0; i < record_count; i++) {
        int pos = -1;
        for (int j = 0; j < count; j++) {
            if (strcmp(buckets[j].category, records[i].category) == 0) { pos = j; break; }
        }
        if (pos < 0 && count < 64) {
            pos = count++;
            snprintf(buckets[pos].category, 64, "%s", records[i].category);
            buckets[pos].total = 0;
        }
        if (pos >= 0) buckets[pos].total += records[i].amount_cents;
    }
    qsort(buckets, (size_t)count, sizeof(Bucket), bucket_cmp);
    return count;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: ledgerbook <cmd> ...\n");
        return 1;
    }
    if (strcmp(argv[1], "init") == 0 && argc == 3) {
        record_count = 0;
        if (!write_records(argv[2])) { fprintf(stderr, "write failed\n"); return 3; }
        printf("ok init\n");
        return 0;
    }
    if (strcmp(argv[1], "add") == 0 && argc == 6) {
        int rc = read_records(argv[2]);
        if (rc != 0) { fprintf(stderr, rc == 3 ? "missing ledger\n" : "corrupt ledger\n"); return rc; }
        long amount = 0;
        if (!parse_amount(argv[4], &amount)) { fprintf(stderr, "invalid amount\n"); return 2; }
        if (record_count >= 256) { fprintf(stderr, "ledger full\n"); return 2; }
        snprintf(records[record_count].category, 64, "%s", argv[3]);
        records[record_count].amount_cents = amount;
        snprintf(records[record_count].note, 128, "%s", argv[5]);
        record_count++;
        if (!write_records(argv[2])) { fprintf(stderr, "write failed\n"); return 3; }
        printf("ok add %d\n", record_count);
        return 0;
    }
    if (strcmp(argv[1], "balance") == 0 && argc == 3) {
        int rc = read_records(argv[2]);
        if (rc != 0) { fprintf(stderr, rc == 3 ? "missing ledger\n" : "corrupt ledger\n"); return rc; }
        long total = 0;
        for (int i = 0; i < record_count; i++) total += records[i].amount_cents;
        printf("%ld\n", total);
        return 0;
    }
    if (strcmp(argv[1], "query") == 0 && argc == 4) {
        int rc = read_records(argv[2]);
        if (rc != 0) { fprintf(stderr, rc == 3 ? "missing ledger\n" : "corrupt ledger\n"); return rc; }
        long subtotal = 0;
        for (int i = 0; i < record_count; i++) {
            if (strcmp(records[i].category, argv[3]) == 0) {
                printf("%s\t%ld\t%s\n", records[i].category, records[i].amount_cents, records[i].note);
                subtotal += records[i].amount_cents;
            }
        }
        printf("subtotal=%ld\n", subtotal);
        return 0;
    }
    if (strcmp(argv[1], "summary") == 0 && argc == 3) {
        int rc = read_records(argv[2]);
        if (rc != 0) { fprintf(stderr, rc == 3 ? "missing ledger\n" : "corrupt ledger\n"); return rc; }
        Bucket buckets[64];
        int count = collect_buckets(buckets);
        for (int i = 0; i < count; i++) {
            printf("%s=%ld\n", buckets[i].category, buckets[i].total);
        }
        return 0;
    }
    if (strcmp(argv[1], "top") == 0 && argc == 3) {
        int rc = read_records(argv[2]);
        if (rc != 0) { fprintf(stderr, rc == 3 ? "missing ledger\n" : "corrupt ledger\n"); return rc; }
        Bucket buckets[64];
        int count = collect_buckets(buckets);
        if (count == 0) { printf("none=0\n"); return 0; }
        int best = 0;
        for (int i = 1; i < count; i++) {
            if (buckets[i].total > buckets[best].total) best = i;
        }
        printf("%s=%ld\n", buckets[best].category, buckets[best].total);
        return 0;
    }
    if (strcmp(argv[1], "export") == 0 && argc == 3) {
        int rc = read_records(argv[2]);
        if (rc != 0) { fprintf(stderr, rc == 3 ? "missing ledger\n" : "corrupt ledger\n"); return rc; }
        printf("LEDGER-V2\n");
        for (int i = 0; i < record_count; i++) {
            printf("%s\t%ld\t%s\n", records[i].category, records[i].amount_cents, records[i].note);
        }
        return 0;
    }
    fprintf(stderr, "unknown command\n");
    return 1;
}
