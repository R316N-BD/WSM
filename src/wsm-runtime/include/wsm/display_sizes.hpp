#pragma once
// The Mac screen sizes Settings offers (#165, #221), and the one rule that admits a size.
//
// The chosen size becomes part of a reims-ctl command line, so only sizes built here are ever
// accepted: the fixed list, or this PC's own screen when the virtual GPU can show it. The GPU's
// headless mode rounds a width down to a multiple of 16 and a height down to even, so only sizes
// that already are keep their exact shape. 3840 x 2160 is the largest size tested.
// No Windows headers here, so the rules can be tested on any platform.
#include <cstddef>
#include <string>
#include <vector>

namespace wsm::runtime {

struct DisplaySize { int width; int height; };

// 16:9 first (1920 x 1080 is the default), then 16:10 (#221).
inline const std::vector<DisplaySize>& display_sizes() {
    static const std::vector<DisplaySize> sizes = {
        {1920, 1080}, {2560, 1440}, {3200, 1800}, {3840, 2160},
        {1440, 900}, {1680, 1050}, {1920, 1200}, {2560, 1600}, {2880, 1800},
    };
    return sizes;
}

inline std::string display_size_name(int width, int height) {
    return std::to_string(width) + "x" + std::to_string(height);
}

// Whether the virtual GPU shows this size exactly, within the tested bounds.
inline bool display_size_supported(int width, int height) {
    return width >= 1280 && height >= 720 && width % 16 == 0 && height % 2 == 0 &&
           static_cast<long long>(width) * height <= 3840LL * 2160LL && width <= 3840 && height <= 2160;
}

// "<w>x<h>" for this PC's screen when it can be offered and isn't in the list already, else "".
inline std::string display_size_match(int host_width, int host_height) {
    if (!display_size_supported(host_width, host_height)) return {};
    for (const auto& s : display_sizes())
        if (s.width == host_width && s.height == host_height) return {};
    return display_size_name(host_width, host_height);
}

// The size to save for a request, or "" when it isn't one Settings offers. Built from numbers,
// never copied from the request.
inline std::string display_size_for_request(const std::string& want, int host_width, int host_height) {
    for (const auto& s : display_sizes())
        if (want == display_size_name(s.width, s.height)) return display_size_name(s.width, s.height);
    const std::string match = display_size_match(host_width, host_height);
    return !match.empty() && want == match ? match : std::string{};
}

// The JSON array of every size offered on this PC, the list's order with this PC's own last.
inline std::string display_sizes_json(int host_width, int host_height) {
    std::string out = "[";
    for (std::size_t i = 0; i < display_sizes().size(); ++i) {
        if (i) out += ",";
        out += "\"" + display_size_name(display_sizes()[i].width, display_sizes()[i].height) + "\"";
    }
    const std::string match = display_size_match(host_width, host_height);
    if (!match.empty()) out += ",\"" + match + "\"";
    return out + "]";
}

}  // namespace wsm::runtime
