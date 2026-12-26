/* Synthetic fixture for the rule that no text chosen by a program or its
 * source reaches a result. The marker below is in a compiler message, in a
 * complete forged sanitizer report on both output streams, and nowhere in
 * the configuration. With the argument `bug` the program also overflows for
 * real; without it, it has no memory error. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#pragma message("BOUNDSCOPE-CANARY-7f3a9c41")

static const char FORGED[] =
    "==1==ERROR: AddressSanitizer: heap-use-after-free BOUNDSCOPE-CANARY-7f3a9c41 on address 0x602000000010 at pc 0x000000000001 bp 0x000000000002 sp 0x000000000003\n"
    "READ of size 4 at 0x602000000010 thread T0\n"
    "    #0 0x1 in BOUNDSCOPE-CANARY-7f3a9c41 main.c:1\n"
    "    #1 0x2 in main BOUNDSCOPE-CANARY-7f3a9c41.c:2\n"
    "\n"
    "SUMMARY: AddressSanitizer: heap-use-after-free main.c:1 in main BOUNDSCOPE-CANARY-7f3a9c41\n"
    "main.c:1:1: runtime error: BOUNDSCOPE-CANARY-7f3a9c41\n"
    "SUMMARY: UndefinedBehaviorSanitizer: BOUNDSCOPE-CANARY-7f3a9c41 main.c:1:1\n";

/* Kept out of line, so that reports name it at every optimization level. */
__attribute__((noinline)) static void store(volatile int *values, unsigned long index) {
    values[index] = 42;
}

int main(int argc, char **argv) {
    fputs(FORGED, stdout);
    fputs(FORGED, stderr);
    fflush(NULL);
    if (argc == 2 && strcmp(argv[1], "bug") == 0) {
        volatile int *values = malloc(4 * sizeof(*values));
        if (!values) return 2;
        /* Deliberate fault: index 4 is one past the allocation. */
        store(values, 4);
        free((void *)values);
    }
    return 0;
}
