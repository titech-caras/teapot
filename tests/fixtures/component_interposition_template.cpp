#include <cstdio>
#include <locale>

// libstdc++ exports this instantiation too. The id remains an external object;
// GCC x64 non-PIC references exercise its GNU_UNIQUE provider via COPY.
template const std::collate<char> &std::use_facet<std::collate<char>>(const std::locale &);
extern "C" const void *external_collate_id();
extern "C" const void *external_collate_facet(const std::locale *);

int main() {
    const std::locale locale = std::locale::classic();
    const std::collate<char> &(*volatile use)(const std::locale &) =
        &std::use_facet<std::collate<char>>;
    const auto &facet = use(locale);
    if (external_collate_id() != &std::collate<char>::id) return 1;
    if (external_collate_facet(&locale) != &facet) return 2;
    if (facet.compare("a", "a" + 1, "b", "b" + 1) >= 0) return 3;
    std::puts("template interposition and locale id identity: OK");
}
