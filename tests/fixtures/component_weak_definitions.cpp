#include <cstdio>

extern "C" void __cxa_pure_virtual() __attribute__((weak));
__attribute__((weak)) volatile int weak_value = 3;
__attribute__((weak, visibility("hidden"))) volatile int hidden_value = 5;
extern "C" int weak_notype;
asm(".pushsection .data\n.weak weak_notype\nweak_notype:\n.long 7\n.popsection\n");

template <typename T> __attribute__((noinline)) T checked(T value) {
    if (value < 0)
        throw value;
    return value + weak_value;
}

__attribute__((noinline)) inline int twice(int value) {
    return value * 2;
}

__attribute__((noinline, visibility("hidden"))) inline int hidden(int value) {
    return value + hidden_value;
}

int main() {
    if (!__cxa_pure_virtual)
        return 1;
    int value = hidden(twice(checked(weak_notype)));
    try {
        value += checked(-weak_value);
    } catch (int error) {
        value -= error;
    }
    std::printf("weak template/inline/data: %d\n", value);
    return value != 28;
}
