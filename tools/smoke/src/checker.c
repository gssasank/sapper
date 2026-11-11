/* Smoke target: a small input checker, built static and stripped. */
#include <stdio.h>
#include <string.h>
static int check(const char *s) { int sum = 0; for (; *s; s++) sum = sum * 31 + *s; return sum == 0x5a1e; }
int main(void) { char buf[64]; if (!fgets(buf, sizeof buf, stdin)) return 1; buf[strcspn(buf, "\n")] = 0;
    puts(check(buf) ? "accepted" : "rejected"); return 0; }
