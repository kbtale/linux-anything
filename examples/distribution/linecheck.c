#include <stdio.h>
#include <string.h>

int main(int argc, char **argv) {
    if (argc != 2) return 2;
    if (strcmp(argv[1], "version") == 0) {
        printf("%d\n", RELEASE);
        return 0;
    }
    if (strcmp(argv[1], "check") == 0) {
        size_t count = 0;
        while (getchar() != EOF) count++;
        printf("%zu\n", count);
        return ferror(stdin) != 0;
    }
    return 2;
}
