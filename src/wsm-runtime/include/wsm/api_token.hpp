#pragma once
// The secret that admits a caller to wsmd's local API (rules in api_auth.hpp).
//
// It lives in %LOCALAPPDATA%\WSM\api\token, a folder restricted to the current Windows account, so
// WSM's own programs can read it but web pages and other accounts on this PC cannot. wsmd creates it
// once and keeps it, so a WSM window stays signed in when wsmd restarts. The uninstaller deletes it.
#include "wsm/api_auth.hpp"
#include "wsm/ssh_private_key.hpp"   // restrict_to_current_account

#include <windows.h>
#include <bcrypt.h>
#include <shlobj.h>

#include <filesystem>
#include <fstream>
#include <string>

#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "shell32.lib")

namespace wsm::runtime {

inline std::filesystem::path api_token_path() {
    wchar_t local[MAX_PATH]{};
    if (FAILED(SHGetFolderPathW(nullptr, CSIDL_LOCAL_APPDATA, nullptr, 0, local)) || !local[0]) return {};
    return std::filesystem::path(local) / L"WSM" / L"api" / L"token";
}

// For WSM's programs: the token, or empty when wsmd has not made one yet.
inline std::string read_api_token() {
    const auto path = api_token_path();
    if (path.empty()) return {};
    std::ifstream in(path, std::ios::binary);
    std::string token;
    if (!in || !std::getline(in, token)) return {};
    token = trim_http_space(token);
    return api_token_well_formed(token) ? token : std::string{};
}

// The header line WSM's programs add to every request to wsmd ("" when there is no token yet).
inline std::string api_token_header_line() {
    const std::string token = read_api_token();
    return token.empty() ? std::string{} : std::string(kApiTokenHeader) + ": " + token + "\r\n";
}

// For wsmd: the existing token, or a new one from the system's cryptographic random generator.
inline bool load_or_create_api_token(std::string& token, std::string& error) {
    namespace fs = std::filesystem;
    token.clear();
    const fs::path path = api_token_path();
    if (path.empty()) { error = "Can't find the local application data folder."; return false; }
    std::error_code ec;
    fs::create_directories(path.parent_path(), ec);
    if (ec) { error = "Can't create the API token folder: " + ec.message(); return false; }
    // The profile folder is already private to this account; this also removes inherited access.
    if (!restrict_to_current_account(path.parent_path(), true)) error = "Couldn't restrict the API token folder to this account.";

    token = read_api_token();
    if (!token.empty()) return true;

    unsigned char bytes[kApiTokenLength / 2]{};
    if (BCryptGenRandom(nullptr, bytes, static_cast<ULONG>(sizeof(bytes)), BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
        error = "The system random number generator failed.";
        return false;
    }
    static const char hex[] = "0123456789abcdef";
    std::string fresh;
    for (unsigned char b : bytes) { fresh.push_back(hex[b >> 4]); fresh.push_back(hex[b & 15]); }
    SecureZeroMemory(bytes, sizeof(bytes));

    // Write beside it and move into place, so a reader never sees half a token.
    const fs::path temp = path.wstring() + L".tmp";
    {
        std::ofstream out(temp, std::ios::binary | std::ios::trunc);
        out << fresh << "\n";
        if (!out.flush()) { error = "Can't write the API token."; return false; }
    }
    if (!MoveFileExW(temp.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        fs::remove(temp, ec);
        error = "Can't save the API token.";
        return false;
    }
    token = fresh;
    return true;
}

}  // namespace wsm::runtime
