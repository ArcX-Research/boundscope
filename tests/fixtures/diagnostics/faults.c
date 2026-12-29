/* Synthetic faults for the diagnostic parser fixtures. Each mode performs
 * exactly one deliberate error; the saved sanitizer reports next to this file
 * were produced by running it. Not an example of how to write C. */
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define NOINLINE __attribute__((noinline))

static int table[4] = {1, 2, 3, 4};

static NOINLINE void write_past_end(volatile int *block, size_t count) {
    block[count] = 7;
}

static NOINLINE int read_past_end(volatile int *block, size_t count) {
    return block[count];
}

static NOINLINE int read_after_free(volatile int *block) {
    return block[0];
}

static NOINLINE void release(volatile int *block) {
    free((void *)block);
}

static NOINLINE int stack_write(size_t index) {
    char buffer[8] = {0};
    char *volatile cursor = buffer;
    cursor[index] = 1;
    return buffer[0];
}

static NOINLINE int global_read(size_t index) {
    int *volatile cursor = table;
    return cursor[index];
}

static NOINLINE int wild_read(uintptr_t address) {
    volatile int *cursor = (volatile int *)address;
    return *cursor;
}

static NOINLINE int add_one(int value) {
    volatile int operand = value;
    return operand + 1;
}

static NOINLINE int divide(int value, int by) {
    volatile int divisor = by;
    return value / divisor;
}

static NOINLINE int shift_left(int value, int by) {
    volatile int amount = by;
    return value << amount;
}

static NOINLINE int index_table(size_t index) {
    volatile size_t at = index;
    return table[at];
}

static NOINLINE void store_null(int *volatile target) {
    *target = 1;
}

int main(int argc, char **argv) {
    const char *mode = argc == 2 ? argv[1] : "";
    volatile int *block = (volatile int *)malloc(4 * sizeof(int));
    if (!block) return 3;
    block[0] = 1;
    if (!strcmp(mode, "heap-overflow-write")) {
        write_past_end(block, 4);
    } else if (!strcmp(mode, "heap-overflow-read")) {
        printf("%d\n", read_past_end(block, 4));
    } else if (!strcmp(mode, "use-after-free")) {
        release(block);
        printf("%d\n", read_after_free(block));
        return 0;
    } else if (!strcmp(mode, "double-free")) {
        release(block);
    } else if (!strcmp(mode, "stack-overflow")) {
        printf("%d\n", stack_write(8));
    } else if (!strcmp(mode, "global-overflow")) {
        printf("%d\n", global_read(4));
    } else if (!strcmp(mode, "wild-read")) {
        printf("%d\n", wild_read(16));
    } else if (!strcmp(mode, "signed-overflow")) {
        printf("%d\n", add_one(INT_MAX));
    } else if (!strcmp(mode, "divide-by-zero")) {
        printf("%d\n", divide(1, 0));
    } else if (!strcmp(mode, "shift")) {
        printf("%d\n", shift_left(1, 40));
    } else if (!strcmp(mode, "index")) {
        printf("%d\n", index_table(4));
    } else if (!strcmp(mode, "null-store")) {
        store_null(NULL);
    } else if (!strcmp(mode, "clean")) {
        puts("clean");
    } else {
        release(block);
        return 2;
    }
    release(block);
    return 0;
}
