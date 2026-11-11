/* Smoke target: a few heap allocations and frees on the current glibc (tcache, fastbins). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
int main(void) {
    char *a = malloc(0x28), *b = malloc(0x28), *c = malloc(0x418);
    char line[64] = {0};
    strcpy(a, "first"); strcpy(b, "second");
    free(a); free(b); free(c);
    if (fgets(line, sizeof line, stdin)) printf("read %zu bytes\n", strlen(line));
    char *d = malloc(0x28);
    printf("reused: %s\n", d == b ? "yes" : "no");
    return 0;
}
