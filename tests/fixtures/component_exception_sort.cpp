// This provider is external: its std::sort instantiation calls back into the
// instrumented executable. It must not be selected for instrumentation.
#include <algorithm>
extern "C" void external_sort(int *first, int *last, bool (*compare)(int, int)) {
    std::sort(first, last, compare);
}
