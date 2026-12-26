/* Boundscope instrument control: one deliberate, isolated fault per mode, so a
 * report can show that the sanitizers it relies on were working in this
 * environment. Valid as C99 to C23 and C++14 to C++23. */
#include <limits.h>
#include <stdlib.h>
#include <string.h>

#if defined(__GNUC__) || defined(__clang__)
#define BOUNDSCOPE_NOINLINE __attribute__((noinline))
#else
#define BOUNDSCOPE_NOINLINE
#endif

static BOUNDSCOPE_NOINLINE int boundscope_control_store(volatile unsigned char *block, size_t index) {
    block[index] = 42;
    return block[index];
}

static BOUNDSCOPE_NOINLINE int boundscope_control_add(int value) {
    volatile int operand = value;
    return operand + 1;
}

int main(int argc, char **argv) {
    volatile size_t size = 8;
    volatile unsigned char *block;
    int stored = 0;
    int sum = 0;
    if (argc != 2) return 2;
    block = (volatile unsigned char *)malloc(size);
    if (!block) return 3;
    if (strcmp(argv[1], "clean") == 0) {
        stored = boundscope_control_store(block, size - 1);
        sum = boundscope_control_add(41);
        free((void *)block);
        return stored == 42 && sum == 42 ? 0 : 4;
    }
    if (strcmp(argv[1], "heap-buffer-overflow") == 0) {
        stored = boundscope_control_store(block, size);
    } else if (strcmp(argv[1], "signed-integer-overflow") == 0) {
        sum = boundscope_control_add(INT_MAX);
    } else {
        free((void *)block);
        return 2;
    }
    free((void *)block);
    /* Reaching this point means the fault was not stopped by a sanitizer. */
    return stored + sum == 0 ? 6 : 5;
}
