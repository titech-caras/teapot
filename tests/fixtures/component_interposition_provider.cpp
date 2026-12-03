#include <getopt.h>
#include <locale>

extern "C" void error(int, int, const char *, ...);
extern "C" int external_interposition() {
    error(0, 0, "external PLT");
    return getopt_long_only(0, nullptr, "", nullptr, nullptr);
}
extern template const std::collate<char> &std::use_facet<std::collate<char>>(const std::locale &);
extern "C" const void *external_collate_id() {
    return &std::collate<char>::id;
}
extern "C" const void *external_collate_facet(const std::locale *locale) {
    return &std::use_facet<std::collate<char>>(*locale);
}
