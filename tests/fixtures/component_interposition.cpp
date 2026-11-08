#include <cstdio>
#include <cstdlib>
#include <getopt.h>

static int errors, options;
extern "C" __attribute__((noinline)) void error(int, int, const char *, ...) {
    ++errors;
}
extern "C" __attribute__((noinline)) int getopt_long_only(
    int, char *const *, const char *, const option *, int *) {
    return ++options;
}
extern "C" int external_interposition();

static int compare(const void *a, const void *b) {
    error(0, 0, "libc callback");
    getopt_long_only(0, nullptr, "", nullptr, nullptr);
    return *static_cast<const int *>(a) - *static_cast<const int *>(b);
}

int main() {
    error(0, 0, "direct");
    if (getopt_long_only(0, nullptr, "", nullptr, nullptr) != 1) return 1;
    if (external_interposition() != 2 || errors != 2) return 2;
    int data[] = {4, 1, 3, 2};
    std::qsort(data, 4, sizeof(int), compare);
    if (errors <= 2 || errors != options) return 3;
    for (int i = 0; i != 4; ++i) if (data[i] != i + 1) return 4;
    std::puts("direct, external PLT, libc callback: OK");
}
