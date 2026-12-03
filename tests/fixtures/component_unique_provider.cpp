#include "component_unique_types.h"

extern "C" int *shared_from_library() {
    return &Shared<int>::value;
}

extern "C" const std::locale::id *id_from_library() {
    return &CounterFacet::id;
}
