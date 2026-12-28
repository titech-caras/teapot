// Leaves frames without passing their exits, then uses the same part of the stack through libc,
// where ASan checks it. argv[1] is the case; the output is its name and 1 if the frames were left.
// Build with -U_FORTIFY_SOURCE: ASan does not check __memset_chk.
#include <csetjmp>
#include <csignal>
#include <cstdio>
#include <cstring>
#include <exception>
#include <stdexcept>
#include <string>
#define FRAME __attribute__((noinline))
enum How { RETURN, THROW, RETHROW, LIBRARY_THROW, LONGJMP, CHECKED_LONGJMP, SIGLONGJMP };
extern "C" void __longjmp_chk(jmp_buf, int) __attribute__((noreturn));  // longjmp with _FORTIFY_SOURCE
static volatile int sink, depth = 6;
static volatile size_t area_size = 8192, part_size = 48;  // volatile: libc calls, no inline code
static sigjmp_buf env;

FRAME void use_stack() { char area[8192]; memset(area, 1, area_size); sink += area[sink & 1023]; }

FRAME void leave(int how) {
    char pad[40];
    memset(pad, how, sizeof pad);
    sink += pad[depth];
    if (how == THROW) throw std::runtime_error("x");
    if (how == RETHROW) throw;
    if (how == LIBRARY_THROW) (void)std::string("abc").at(depth);
    if (how == LONGJMP) longjmp(env, 1);
    if (how == CHECKED_LONGJMP) __longjmp_chk(env, 1);
    if (how == SIGLONGJMP) siglongjmp(env, 1);
}

FRAME void frames(int n, int how) {
    char pad[24];
    memset(pad, n, sizeof pad);
    if (n) frames(n - 1, how); else leave(how);
    sink += pad[n];
}

struct Guard {
    char name[24];
    FRAME Guard() { memset(name, 1, sizeof name); }
    FRAME ~Guard() { char copy[24]; memcpy(copy, name, sizeof copy); sink += copy[3]; }
};

FRAME void destructors(int n, int how) {
    Guard guard;
    char pad[24];
    memset(pad, n, sizeof pad);
    if (n) destructors(n - 1, how); else leave(how);
    sink += pad[n];
}

FRAME size_t strings(const char *text, int how) {  // its clean-up code checks the canary
    std::string a(text), b(text);
    a += "0123456789abcdefghijklmnop";
    b += a;
    leave(how);
    return a.size() + b.size();
}

FRAME void rethrow(int n) {
    try { destructors(n, THROW); } catch (std::exception &) { frames(n, RETHROW); }
}

FRAME void rethrow_pointer(int n) {
    std::exception_ptr pointer;
    try { destructors(n, THROW); } catch (...) { pointer = std::current_exception(); }
    frames(1, RETURN);
    std::rethrow_exception(pointer);
}

__attribute__((noinline, cold)) void rare(char *p) { memset(p, 2, 16); }
FRAME int cold_part(int n) {  // GCC moves the branch to cold_part.cold, with a buffer at rsp
    char at_rsp[64];
    memset(at_rsp, 1, sizeof at_rsp);
    if (n) { rare(at_rsp); memset(at_rsp, 3, part_size); n += at_rsp[n]; }
    return n + at_rsp[5];
}

template <class Run> FRAME int caught(Run run) {
    int left = 0;
    try { run(); } catch (std::exception &) { left = 1; }
    use_stack();
    return left;
}
template <class Run> FRAME int jumped(Run run) {
    if (sigsetjmp(env, 1) == 0) { run(); return 0; }
    use_stack();
    return 1;
}

int main(int, char **argv) {
    const std::string name = argv[1];
    const int n = depth;
    int left = -1;
    if (name == "return") left = caught([=] { destructors(n, RETURN); strings("hello", RETURN); });
    if (name == "throw") left = caught([=] { frames(n, THROW); });
    if (name == "destructors") left = caught([=] { destructors(n, THROW); });
    if (name == "strings") left = caught([=] { strings("hello", THROW); });
    if (name == "library") left = caught([=] { destructors(n, LIBRARY_THROW); });
    if (name == "rethrow") left = caught([=] { rethrow(n); });
    if (name == "rethrow_pointer") left = caught([=] { rethrow_pointer(n); });
    if (name == "longjmp") left = jumped([=] { frames(n, LONGJMP); });
    if (name == "checked_longjmp") left = jumped([=] { frames(n, CHECKED_LONGJMP); });
    if (name == "siglongjmp") left = jumped([=] { frames(n, SIGLONGJMP); });
    if (name == "cold") left = caught([=] { sink += cold_part(n); });
    printf("%s %d\n", name.c_str(), left);
}
