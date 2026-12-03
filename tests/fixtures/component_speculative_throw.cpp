// The only application external calls are on the never-taken throw/catch path.
// VERBOSE must report an EXT_LIB rollback while the architectural exit is zero.
namespace {
struct Error {};
volatile int condition = 0;
}
int main() {
    try {
        if (condition)
            throw Error{};
    } catch (...) {
        return 17;
    }
    return 0;
}
