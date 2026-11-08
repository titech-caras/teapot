#include <bitset>
#include <cstdio>

namespace {
struct Error { int value; };
struct Guard {
    int value;
    explicit Guard(int n) : value(n) { std::printf("open %d\n", value); }
    ~Guard() noexcept(false) { std::printf("close %d\n", value); }
};
Guard global(90);
volatile int input = 7;

__attribute__((noinline)) void leaf(int n) { if (n) throw Error{n}; }
__attribute__((noinline)) void middle(int n) { Guard a(1); leaf(n); }
__attribute__((noinline)) void outer(int n) {
    Guard a(2);
    try { middle(n); }
    catch (Error e) { std::printf("rethrow %d\n", e.value); throw; }
}
__attribute__((noinline)) void local() {
    static Guard g(91);
    std::puts("local");
}
}

int main() {
    local(); local();
    try { outer(input); }
    catch (Error e) { std::printf("caught %d\n", e.value); }
    try {
        try { leaf(input); }
        catch (...) { std::puts("nested"); throw; }
    } catch (...) { std::puts("any"); }
    // The bounds check throws std::out_of_range from external libstdc++.
    try { std::bitset<1> bits; std::printf("%d\n", bits.test(input)); }
    catch (...) { std::puts("range"); }
    input = 0;
    leaf(input); // The speculative taken edge reaches exception allocation.
    std::puts("done");
}
