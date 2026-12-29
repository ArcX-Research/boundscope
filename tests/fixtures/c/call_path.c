#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Folds a record into a 16-bit digest; `mode` selects the mixing rule. */
static int digest(const unsigned char *data, int count, int mode) {
  int sum = mode;
  for (int i = 0; i <= count; i++) { /* defect: reads data[count] */
    switch (mode) {
    case 0: sum = (sum * 31 + data[i]) & 0xffff; break;
    case 1: sum = ((sum << 3) ^ (sum >> 2) ^ data[i]) & 0xffff; break;
    case 2: sum = (sum + data[i] * (i + 1)) % 65521; break;
    default: sum = (sum ^ data[i]) & 0xffff; break;
    }
  }
  for (int round = 0; round < 3; round++) {
    sum = ((sum >> 5) | (sum << 11)) & 0xffff;
    if (sum & 1) sum ^= 0xa001;
    if (sum % 7 == 3) sum = (sum * 5 + round) & 0xffff;
  }
  if (sum == 0) sum = count % 251 + 1;
  return sum;
}

int main(int argc, char **argv) {
  int count = argc > 1 ? atoi(argv[1]) : 8;
  int mode = argc > 2 ? atoi(argv[2]) : 0;
  unsigned char *data = malloc((size_t)count);
  for (int i = 0; i < count; i++) data[i] = (unsigned char)i;
  printf("%d\n", digest(data, count, mode));
  free(data);
  return 0;
}
