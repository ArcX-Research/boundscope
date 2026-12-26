/* The project's own header. It has the file name of a C++ library header and
 * far fewer lines. */
inline int twice(int value) { return 2 * value; }

__attribute__((noinline)) inline int fifth(const int *block) { return block[4]; }
