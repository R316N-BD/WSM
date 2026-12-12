#pragma once
// Who may use wsmd's local API on 127.0.0.1:17421.
//
// Listening on loopback keeps other computers out, but not web pages: any site open in a browser on
// this PC can send requests to 127.0.0.1, and another Windows account on the same PC shares the same
// loopback. So every request must carry a secret token that only this Windows account can read
// (see api_token.hpp):
//   - native WSM programs send it in the X-WSM-Token header;
//   - the WSM window (WebView2) opens a page once with ?wsm_auth=<token>. wsmd answers with an
//     HttpOnly, SameSite=Strict cookie and a redirect to the same page without the token, so later
//     requests from the page (fetch, scripts, images) carry the cookie by themselves. That cookie
//     exists only in WSM's own WebView2 profile, never in the user's web browser.
// The Host header must also name loopback, which defeats DNS rebinding (a site whose name is made to
// resolve to 127.0.0.1 still sends its own name as Host).
//
// No Windows headers here, so the rules can be tested on any platform.
#include <cctype>
#include <cstddef>
#include <string>

namespace wsm::runtime {

inline constexpr const char* kApiTokenHeader = "X-WSM-Token";
inline constexpr const char* kApiCookie = "wsm_auth";
inline constexpr const char* kApiBootstrapParam = "wsm_auth";
inline constexpr std::size_t kApiTokenLength = 64;   // 32 random bytes as lowercase hex

inline bool api_token_well_formed(const std::string& token) {
    if (token.size() != kApiTokenLength) return false;
    for (char c : token)
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    return true;
}

// Compares in time independent of where the strings differ, so response timing can't reveal the token.
inline bool api_tokens_equal(const std::string& a, const std::string& b) {
    if (a.size() != b.size()) return false;
    unsigned char diff = 0;
    for (std::size_t i = 0; i < a.size(); ++i)
        diff |= static_cast<unsigned char>(a[i]) ^ static_cast<unsigned char>(b[i]);
    return diff == 0;
}

inline bool ascii_iequals(const std::string& a, const std::string& b) {
    if (a.size() != b.size()) return false;
    for (std::size_t i = 0; i < a.size(); ++i)
        if (std::tolower(static_cast<unsigned char>(a[i])) != std::tolower(static_cast<unsigned char>(b[i]))) return false;
    return true;
}

inline std::string trim_http_space(const std::string& s) {
    std::size_t b = 0, e = s.size();
    while (b < e && (s[b] == ' ' || s[b] == '\t')) ++b;
    while (e > b && (s[e - 1] == ' ' || s[e - 1] == '\t' || s[e - 1] == '\r')) --e;
    return s.substr(b, e - b);
}

// Value of a request header (case-insensitive name), searched only in the header block. Empty when
// absent. found is set when the header is present, even with an empty value.
inline std::string http_header_value(const std::string& request, const std::string& name, bool* found = nullptr) {
    if (found) *found = false;
    const std::size_t end = request.find("\r\n\r\n");
    const std::string head = request.substr(0, end);
    std::size_t line = head.find("\r\n");   // skip the request line
    while (line != std::string::npos) {
        const std::size_t start = line + 2;
        const std::size_t next = head.find("\r\n", start);
        const std::string text = head.substr(start, next == std::string::npos ? std::string::npos : next - start);
        const std::size_t colon = text.find(':');
        if (colon != std::string::npos && ascii_iequals(trim_http_space(text.substr(0, colon)), name)) {
            if (found) *found = true;
            return trim_http_space(text.substr(colon + 1));
        }
        line = next;
    }
    return {};
}

// "a=1; b=2" -> value of name, or empty.
inline std::string http_cookie_value(const std::string& cookie_header, const std::string& name) {
    std::size_t pos = 0;
    while (pos <= cookie_header.size()) {
        std::size_t semi = cookie_header.find(';', pos);
        const std::string pair = trim_http_space(cookie_header.substr(pos, semi == std::string::npos ? std::string::npos : semi - pos));
        const std::size_t eq = pair.find('=');
        if (eq != std::string::npos && pair.substr(0, eq) == name) return pair.substr(eq + 1);
        if (semi == std::string::npos) break;
        pos = semi + 1;
    }
    return {};
}

// "a=1&b=2" -> value of name, or empty. The token is plain hex, so no percent-decoding is needed.
inline std::string url_query_value(const std::string& query, const std::string& name) {
    std::size_t pos = 0;
    while (pos <= query.size()) {
        std::size_t amp = query.find('&', pos);
        const std::string pair = query.substr(pos, amp == std::string::npos ? std::string::npos : amp - pos);
        const std::size_t eq = pair.find('=');
        if (eq != std::string::npos && pair.substr(0, eq) == name) return pair.substr(eq + 1);
        if (amp == std::string::npos) break;
        pos = amp + 1;
    }
    return {};
}

// Loopback as the WSM window (127.0.0.1:17421) or WSM's own programs (127.0.0.1) name it.
inline bool api_host_allowed(const std::string& host, unsigned port) {
    const std::string p = ":" + std::to_string(port);
    return host == "127.0.0.1" || host == "127.0.0.1" + p ||
           ascii_iequals(host, "localhost") || ascii_iequals(host, "localhost" + p);
}

// The pages the WSM window opens first; only these exchange ?wsm_auth= for the cookie.
inline bool api_bootstrap_page(const std::string& path) {
    return path == "/" || path == "/index.html" || path == "/setup" || path == "/setup.html";
}

enum class ApiAccess {
    Allowed,      // carries the token: serve it
    Bootstrap,    // a WSM window page carrying ?wsm_auth=<token>: set the cookie, redirect to path
    BadHost,      // not addressed to loopback (DNS rebinding or a misdirected request): 403
    Unauthorized, // no valid token: 401
};

// request is the raw HTTP request; method, path (without the query) and query are already split out.
inline ApiAccess check_api_request(const std::string& request, const std::string& method, const std::string& path,
                                   const std::string& query, const std::string& token, unsigned port) {
    bool has_host = false;
    const std::string host = http_header_value(request, "Host", &has_host);
    if (!has_host || !api_host_allowed(host, port)) return ApiAccess::BadHost;
    if (!api_token_well_formed(token)) return ApiAccess::Unauthorized;   // never accept a missing or broken token

    if (api_tokens_equal(http_header_value(request, kApiTokenHeader), token)) return ApiAccess::Allowed;
    if (api_tokens_equal(http_cookie_value(http_header_value(request, "Cookie"), kApiCookie), token))
        return ApiAccess::Allowed;
    if (method == "GET" && api_bootstrap_page(path) &&
        api_tokens_equal(url_query_value(query, kApiBootstrapParam), token))
        return ApiAccess::Bootstrap;
    return ApiAccess::Unauthorized;
}

// The answer to a Bootstrap request: keep the token out of the address bar, history and the page's
// own URL (which the WSM window checks before it trusts a page's messages).
inline std::string api_bootstrap_response(const std::string& path, const std::string& token) {
    return "HTTP/1.1 302 Found\r\n"
           "Location: " + path + "\r\n"
           "Set-Cookie: " + std::string(kApiCookie) + "=" + token + "; Path=/; HttpOnly; SameSite=Strict\r\n"
           "Cache-Control: no-store\r\n"
           "Referrer-Policy: no-referrer\r\n"
           "Content-Length: 0\r\n"
           "Connection: close\r\n\r\n";
}

}  // namespace wsm::runtime
