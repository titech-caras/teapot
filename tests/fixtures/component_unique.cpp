#include <cstdio>
#include "component_unique_types.h"

#ifdef UNIQUE_EXTERNAL_PROVIDER
extern "C" int *shared_from_library();
extern "C" const std::locale::id *id_from_library();
#endif

int main() {
    auto *facet = new CounterFacet;
    std::locale first(std::locale::classic(), facet);
    std::locale second(first);
    // libstdc++ installs and looks up the facet using this inline static id.
    const auto &found = std::use_facet<CounterFacet>(second);
    if (&found != facet || found.address() != &Shared<int>::value)
        return 1;
#ifdef UNIQUE_EXTERNAL_PROVIDER
    if (shared_from_library() != &Shared<int>::value ||
        id_from_library() != &CounterFacet::id)
        return 2;
#endif
    ++*found.address();
    std::printf("unique identity: %d\n", Shared<int>::value);
    return Shared<int>::value != 42;
}
