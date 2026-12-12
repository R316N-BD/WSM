// Who may use wsmd's local API: the token, the WSM window's cookie and the Host check (api_auth.hpp).
#include "wsm/api_auth.hpp"

#include <cstdio>
#include <string>

using namespace wsm::runtime;

static int failures = 0;
#define CHECK(x) do { if (!(x)) { std::printf("FAIL %s:%d %s\n", __FILE__, __LINE__, #x); ++failures; } } while (0)

static const std::string kToken = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
static const std::string kOther = "f123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

static ApiAccess check(const std::string& head, const std::string& method, const std::string& path,
                       const std::string& query = "", const std::string& token = kToken) {
    const std::string request = method + " " + path + (query.empty() ? "" : "?" + query) + " HTTP/1.1\r\n" + head + "\r\n";
    return check_api_request(request, method, path, query, token, 17421);
}

int main() {
    CHECK(api_token_well_formed(kToken));
    CHECK(!api_token_well_formed(""));
    CHECK(!api_token_well_formed(kToken.substr(1)));
    CHECK(!api_token_well_formed("0123456789ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef"));
    CHECK(!api_token_well_formed("0123456789abcdeg0123456789abcdef0123456789abcdef0123456789abcdef"));
    CHECK(api_tokens_equal(kToken, kToken));
    CHECK(!api_tokens_equal(kToken, kOther));
    CHECK(!api_tokens_equal(kToken, ""));

    // WSM's programs: the header, as wsmlaunch and WsmManager send it.
    CHECK(check("Host: 127.0.0.1\r\nX-WSM-Token: " + kToken + "\r\n", "POST", "/api/apps/launch") == ApiAccess::Allowed);
    CHECK(check("host: 127.0.0.1:17421\r\nx-wsm-token:" + kToken + "\r\n", "GET", "/api/apps") == ApiAccess::Allowed);
    CHECK(check("Host: 127.0.0.1\r\nX-WSM-Token: " + kOther + "\r\n", "POST", "/api/apps/launch") == ApiAccess::Unauthorized);
    CHECK(check("Host: 127.0.0.1\r\nX-WSM-Token: \r\n", "POST", "/api/apps/launch") == ApiAccess::Unauthorized);

    // A web page: a simple cross-site POST carries no token at all.
    CHECK(check("Host: 127.0.0.1:17421\r\nOrigin: https://evil.example\r\nContent-Type: text/plain\r\n",
                "POST", "/api/provision/delete") == ApiAccess::Unauthorized);
    CHECK(check("Host: 127.0.0.1:17421\r\n", "POST", "/api/stream/key") == ApiAccess::Unauthorized);
    CHECK(check("Host: 127.0.0.1:17421\r\n", "OPTIONS", "/api/stream/key") == ApiAccess::Unauthorized);
    CHECK(check("Host: 127.0.0.1:17421\r\n", "GET", "/") == ApiAccess::Unauthorized);

    // DNS rebinding: the token doesn't help a request addressed to another name.
    CHECK(check("Host: evil.example:17421\r\nX-WSM-Token: " + kToken + "\r\n", "GET", "/api/apps") == ApiAccess::BadHost);
    CHECK(check("Host: 127.0.0.1.evil.example\r\nX-WSM-Token: " + kToken + "\r\n", "GET", "/api/apps") == ApiAccess::BadHost);
    CHECK(check("Host: 127.0.0.1:8080\r\nX-WSM-Token: " + kToken + "\r\n", "GET", "/api/apps") == ApiAccess::BadHost);
    CHECK(check("X-WSM-Token: " + kToken + "\r\n", "GET", "/api/apps") == ApiAccess::BadHost);
    CHECK(check("Host: LOCALHOST:17421\r\nX-WSM-Token: " + kToken + "\r\n", "GET", "/api/apps") == ApiAccess::Allowed);

    // The WSM window: ?wsm_auth= on its first page becomes a cookie, then the cookie is enough.
    CHECK(check("Host: 127.0.0.1:17421\r\n", "GET", "/", "wsm_auth=" + kToken) == ApiAccess::Bootstrap);
    CHECK(check("Host: 127.0.0.1:17421\r\n", "GET", "/setup", "x=1&wsm_auth=" + kToken) == ApiAccess::Bootstrap);
    CHECK(check("Host: 127.0.0.1:17421\r\n", "GET", "/", "wsm_auth=" + kOther) == ApiAccess::Unauthorized);
    CHECK(check("Host: 127.0.0.1:17421\r\n", "GET", "/api/apps", "wsm_auth=" + kToken) == ApiAccess::Unauthorized);
    CHECK(check("Host: 127.0.0.1:17421\r\n", "POST", "/", "wsm_auth=" + kToken) == ApiAccess::Unauthorized);
    CHECK(check("Host: 127.0.0.1:17421\r\nCookie: a=b; wsm_auth=" + kToken + "; c=d\r\n", "POST", "/api/vm/start") == ApiAccess::Allowed);
    CHECK(check("Host: 127.0.0.1:17421\r\nCookie: wsm_auth=" + kOther + "\r\n", "POST", "/api/vm/start") == ApiAccess::Unauthorized);
    CHECK(check("Host: 127.0.0.1:17421\r\nCookie: xwsm_auth=" + kToken + "\r\n", "POST", "/api/vm/start") == ApiAccess::Unauthorized);

    // A header named in the body is not a header.
    {
        const std::string req = "POST /api/apps/install HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\nX-WSM-Token: " + kToken;
        CHECK(check_api_request(req, "POST", "/api/apps/install", "", kToken, 17421) == ApiAccess::Unauthorized);
    }

    // Without a usable token wsmd admits no one, whatever the caller sends.
    CHECK(check("Host: 127.0.0.1\r\nX-WSM-Token: \r\n", "GET", "/api/apps", "", "") == ApiAccess::Unauthorized);
    CHECK(check("Host: 127.0.0.1:17421\r\n", "GET", "/", "wsm_auth=", "") == ApiAccess::Unauthorized);

    const std::string redirect = api_bootstrap_response("/setup", kToken);
    CHECK(redirect.rfind("HTTP/1.1 302 Found\r\n", 0) == 0);
    CHECK(redirect.find("\r\nLocation: /setup\r\n") != std::string::npos);
    CHECK(redirect.find("Set-Cookie: wsm_auth=" + kToken + "; Path=/; HttpOnly; SameSite=Strict\r\n") != std::string::npos);
    CHECK(redirect.find("Access-Control") == std::string::npos);

    if (!failures) std::printf("api auth: all checks passed\n");
    return failures ? 1 : 0;
}
