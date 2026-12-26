#include <stdio.h>
#include <stdlib.h>

int record(volatile int *slots, size_t count, unsigned channel, int reading);

int main(void) {
    unsigned char pair[2];
    if (fread(pair, 1, 2, stdin) != 2) return 2;
    volatile int *slots = calloc(4, sizeof(*slots));
    if (!slots) return 3;
    int accepted = record(slots, 4, pair[0], pair[1]);
    printf("%d %d %d %d %d\n", accepted, slots[0], slots[1], slots[2], slots[3]);
    free((void *)slots);
    return 0;
}
