#include <algorithm>
#include <format>
#include <iostream>
#include <ranges>
#include <vector>

int main() {
    std::vector v{5, 1, 4, 2, 3};
    std::ranges::sort(v);
    std::cout << std::format("Hello from MSVC {}:", _MSC_FULL_VER);
    for (int x : v) std::cout << ' ' << x;
    std::cout << '\n';
}
