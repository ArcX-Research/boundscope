/* Deliberately faulty synthetic example. There are four sensor channels. */
#include <stddef.h>

int record(volatile int *slots, size_t count, unsigned channel, int reading) {
    if (channel > count) return 0;
    slots[channel] = reading;
    return 1;
}
