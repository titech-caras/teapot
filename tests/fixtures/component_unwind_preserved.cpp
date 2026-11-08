#include <cstdio>
namespace {
struct Error {};
volatile int seed = 42;
__attribute__((noinline)) void leaf() { throw Error{}; }
__attribute__((noinline)) void middle() { leaf(); }
}
int main() {
    int preserved = seed;
    try { middle(); }
    catch (...) { std::printf("preserved %d\n", preserved); }
}
