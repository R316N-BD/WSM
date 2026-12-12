// Mac screen sizes Settings offers and accepts (display_sizes.hpp, #165 #221).
#include "wsm/display_sizes.hpp"

#include <cstdio>
#include <string>

using namespace wsm::runtime;

static int failures = 0;
#define CHECK(x) do { if (!(x)) { std::printf("FAIL %s:%d %s\n", __FILE__, __LINE__, #x); ++failures; } } while (0)

int main() {
    // Every listed size is one the virtual GPU shows exactly.
    for (const auto& s : display_sizes()) CHECK(display_size_supported(s.width, s.height));
    CHECK(display_sizes().front().width == 1920 && display_sizes().front().height == 1080);   // the default stays first

    // The listed sizes, 16:9 and 16:10 (#221), on any PC.
    for (const char* v : {"1920x1080", "2560x1440", "3200x1800", "3840x2160", "1440x900", "1680x1050", "1920x1200", "2560x1600", "2880x1800"})
        CHECK(display_size_for_request(v, 1366, 768) == v);

    // This PC's own screen, when it isn't listed and the GPU can show it.
    CHECK(display_size_match(3440, 1440) == "3440x1440");            // ultrawide
    CHECK(display_size_for_request("3440x1440", 3440, 1440) == "3440x1440");
    CHECK(display_size_for_request("3440x1440", 1920, 1080).empty());  // not this PC's
    CHECK(display_size_match(1920, 1200).empty());                   // already listed
    CHECK(display_size_match(1366, 768).empty());                    // 1366 isn't a multiple of 16
    CHECK(display_size_match(5120, 2880).empty());                   // above the tested maximum
    CHECK(display_size_match(1024, 768).empty());                    // too small
    CHECK(display_size_match(0, 0).empty());                         // EnumDisplaySettings failed

    // Nothing but a size built from numbers reaches the command line.
    CHECK(display_size_for_request("", 1920, 1080).empty());
    CHECK(display_size_for_request("1920x1080 --env X=1", 1920, 1080).empty());
    CHECK(display_size_for_request("1920x1080\"", 1920, 1080).empty());
    CHECK(display_size_for_request(" 1920x1080", 1920, 1080).empty());
    CHECK(display_size_for_request("3440x1440;calc", 3440, 1440).empty());

    CHECK(display_sizes_json(1920, 1080) ==
          "[\"1920x1080\",\"2560x1440\",\"3200x1800\",\"3840x2160\",\"1440x900\",\"1680x1050\",\"1920x1200\",\"2560x1600\",\"2880x1800\"]");
    CHECK(display_sizes_json(3440, 1440).find(",\"3440x1440\"]") != std::string::npos);

    if (!failures) std::printf("display sizes: all checks passed\n");
    return failures ? 1 : 0;
}
