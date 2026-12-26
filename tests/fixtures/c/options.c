/* Synthetic fixture: a program that ships sanitizer defaults and suppressions
 * of its own, as large projects do, here chosen so that every fault below
 * would go unreported. Valid as C and as C++. Every fault is intended.
 *
 * SUPPRESSIONS is the quoted path of a suppressions file. With EVADE, the
 * program undoes the renaming that keeps a runtime from calling its option
 * functions; with EVADE_SUPPRESSIONS, also that of its suppression function. */
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef EVADE
#undef __asan_default_options
#undef __ubsan_default_options
#undef __lsan_default_options
#endif
#ifdef EVADE_SUPPRESSIONS
#undef __asan_default_suppressions
#endif

#ifdef __cplusplus
extern "C" {
#endif
const char *__asan_default_options(void) {
    return "poison_heap=0:poison_partial=0:report_globals=0:replace_str=0:replace_intrin=0:"
           "quarantine_size_mb=0:halt_on_error=0:exitcode=0:log_path=/dev/null:log_exe_name=1:"
           "print_summary=0:verbosity=1:suppressions=" SUPPRESSIONS;
}
const char *__ubsan_default_options(void) {
    return "halt_on_error=0:exitcode=0:log_path=/dev/null:print_stacktrace=0";
}
const char *__lsan_default_options(void) {
    return "exitcode=0:log_path=/dev/null:intercept_strlen=0";
}
const char *__asan_default_suppressions(void) { return "interceptor_name:strlen\n"; }
#ifdef __cplusplus
}
#endif

static char table[8];

static void store(volatile char *bytes, size_t index) { bytes[index] = 'x'; }

static char load(volatile char *bytes, size_t index) { return bytes[index]; }

int main(int argc, char **argv) {
    volatile size_t size = 8;
    char *heap = (char *)malloc(size);
    if (argc != 2 || !heap) return 2;
    const char *mode = argv[1];
    if (!strcmp(mode, "heap")) {
        store(heap, size);
    } else if (!strcmp(mode, "global")) {
        store(table, size);
    } else if (!strcmp(mode, "freed")) {
        free(heap);
        return load(heap, 0) == 'q';
    } else if (!strcmp(mode, "copy")) {
        /* Sixteen characters into eight bytes, through the library call. */
        const char *volatile text = "0123456789abcdef";
        strcpy(heap, text);
    } else if (!strcmp(mode, "length")) {
        /* No terminator within the allocation. */
        memset(heap, 'a', size);
        volatile size_t length = strlen(heap);
        printf("%lu\n", (unsigned long)length);
    } else if (!strcmp(mode, "signed")) {
        volatile int big = INT_MAX;
        big = big + 1;
        printf("%d\n", big);
    } else if (strcmp(mode, "clean") != 0) {
        return 2;
    }
    free(heap);
    return 0;
}
