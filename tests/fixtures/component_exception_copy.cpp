#include <cstdio>
#include <cstring>
#include <stdexcept>
#include <typeinfo>

// An explicit ABI reference also exercises a vtable COPY, where the compiler
// uses one. The constructor in external libstdc++ must install this same table.
extern const unsigned char runtime_vtable[] asm("_ZTVSt13runtime_error");

int main() {
    std::runtime_error object("copy");
    const void *vptr, *type;
    std::memcpy(&vptr, &object, sizeof(vptr));
    std::memcpy(&type, runtime_vtable + sizeof(void *), sizeof(type));
    if (vptr != runtime_vtable + 2 * sizeof(void *) || type != &typeid(object))
        return 1;
    try {
        throw std::runtime_error("copy");
    } catch (const std::exception &error) {
        if (std::strcmp(error.what(), "copy"))
            return 2;
        std::printf("external typeinfo and vtable: %s\n", error.what());
    }
}
