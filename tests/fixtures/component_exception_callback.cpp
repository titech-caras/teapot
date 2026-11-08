#include <cstdio>
extern "C" void external_sort(int *, int *, bool (*)(int, int));
namespace {
struct Error {};
volatile int seed = 42;
__attribute__((noinline)) bool compare(int, int) { throw Error{}; }
}
int main() {
    int preserved = seed;
    int values[] = {3, 1, 2};
    try { external_sort(values, values + 3, compare); }
    catch (...) { std::printf("callback %d\n", preserved); }
}
