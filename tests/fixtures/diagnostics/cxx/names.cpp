/* Synthetic faults for the diagnostic parser fixtures: function names and
 * frames that the C program next to this directory cannot produce. Each mode
 * performs exactly one deliberate error; the saved sanitizer reports in the
 * directories beside this file were produced by running it. Not an example of
 * how to write C++. */
#include "function.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <map>
#include <string>
#include <vector>

#define NOINLINE __attribute__((noinline))

namespace {

struct Reader {
    virtual ~Reader() {}
    virtual int first(const int *block) = 0;
};

struct Counter {
    virtual ~Counter() {}
    virtual int last(const int *block) = 0;
    int calls = 0;
};

/* `last` is reached through the second base, by way of a thunk. */
struct Both : Reader, Counter {
    int first(const int *block) override { return block[0]; }
    int last(const int *block) override { return block[4]; }
};

struct Stream {
    virtual ~Stream() {}
    virtual int flush(const int *block) = 0;
    int written = 0;
};

/* `flush` is reached through the virtual base, by way of a thunk. */
struct Buffered : virtual Stream {
    int flush(const int *block) override { return block[4]; }
    int pending = 0;
};

} // namespace

namespace lib {

template <short Offset> struct Shifted {
    NOINLINE static int get(const int *block) { return block[Offset + 5]; }
};

} // namespace lib

using Index = std::map<std::string, std::vector<int>>;
using Catalog = std::map<std::string, std::map<std::string, std::vector<std::string>>>;

NOINLINE static int first_of(const Index &index, const std::string &key) {
    const std::vector<int> &row = index.at(key);
    return row.data()[row.size()];
}

NOINLINE static int width_of(const Catalog &catalog, const Catalog &fallback, const int *block) {
    return block[4] + static_cast<int>(catalog.size() + fallback.size());
}

NOINLINE static int last_of(Counter *counter, const int *block) {
    return counter->last(block);
}

NOINLINE static int flush_of(Stream *stream, const int *block) {
    return stream->flush(block);
}

NOINLINE static void call(void (*volatile function)()) {
    function();
}

int main(int argc, char **argv) {
    const char *mode = argc == 2 ? argv[1] : "";
    int *block = new int[4]();
    if (!std::strcmp(mode, "thunk")) {
        Both both;
        std::printf("%d\n", last_of(&both, block));
    } else if (!std::strcmp(mode, "virtual-thunk")) {
        Buffered buffered;
        std::printf("%d\n", flush_of(&buffered, block));
    } else if (!std::strcmp(mode, "negative-template")) {
        std::printf("%d\n", lib::Shifted<-1>::get(block));
    } else if (!std::strcmp(mode, "long-name")) {
        Index index;
        index["a"] = {1, 2, 3};
        std::printf("%d\n", first_of(index, "a"));
    } else if (!std::strcmp(mode, "longer-name")) {
        Catalog catalog;
        std::printf("%d\n", width_of(catalog, catalog, block));
    } else if (!std::strcmp(mode, "library-header")) {
        std::function<int(int)> read = [block](int index) { return block[index]; };
        std::printf("%d\n", read(twice(argc)));
    } else if (!std::strcmp(mode, "project-header")) {
        std::printf("%d\n", fifth(block));
    } else if (!std::strcmp(mode, "null-call")) {
        call(nullptr);
    } else if (!std::strcmp(mode, "abort")) {
        std::abort();
    }
    delete[] block;
    return 0;
}
