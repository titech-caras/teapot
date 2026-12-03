#pragma once
#include <locale>

template <typename T> struct Shared {
    inline static int value = 41;
};

struct CounterFacet : std::locale::facet {
    inline static std::locale::id id;
    int *address() const { return &Shared<int>::value; }
};
