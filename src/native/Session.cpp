// Copyright (c) 2026 ADBC Drivers Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//         http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

#include "native/Session.h"

#include <algorithm>
#include <cmath>

#include <curl/curl.h>
#include <nlohmann/json.hpp>

namespace firebolt::adbc::native
{

namespace
{
    constexpr std::string_view SCHEME = "SCRAM-SHA-256";
    constexpr size_t MAX_SESSION_ID_SIZE = 4096;
    constexpr size_t MAX_AUTH_DATA_SIZE = 2732; // Base64 of a 2048-byte server-first message.
    constexpr auto MAX_TRACKED_LIFETIME = std::chrono::hours(24 * 365);

    std::string_view trimSpaces(std::string_view text)
    {
        const size_t first = text.find_first_not_of(" \t");
        if (first == std::string_view::npos)
            return {};
        return text.substr(first, text.find_last_not_of(" \t") - first + 1);
    }

    bool isSidByte(unsigned char byte)
    {
        return (byte >= 'a' && byte <= 'z') || (byte >= 'A' && byte <= 'Z') || (byte >= '0' && byte <= '9') || byte == '.' || byte == '_'
            || byte == '~' || byte == '-';
    }

    struct AuthFields
    {
        std::string_view sid;
        std::string_view data;
    };

    std::optional<AuthFields> parseAuthFields(std::string_view header)
    {
        if (header.size() > MAX_SESSION_ID_SIZE + MAX_AUTH_DATA_SIZE + 32)
            return std::nullopt;
        const size_t comma = header.find(',');
        if (comma == std::string_view::npos)
            return std::nullopt;
        auto first = trimSpaces(header.substr(0, comma));
        auto second = trimSpaces(header.substr(comma + 1));
        if (first.starts_with("data="))
            std::swap(first, second);
        if (!first.starts_with("sid=") || !second.starts_with("data="))
            return std::nullopt;
        const auto sid = first.substr(4);
        const auto data = second.substr(5);
        if (sid.empty() || sid.size() > MAX_SESSION_ID_SIZE || !std::ranges::all_of(sid, isSidByte) || data.empty()
            || data.size() > MAX_AUTH_DATA_SIZE)
            return std::nullopt;
        return AuthFields{sid, data};
    }

    Status unexpectedStatus(long code)
    {
        return {ADBC_STATUS_IO, "SCRAM login received unexpected HTTP status " + std::to_string(code)};
    }

    Status malformedReply()
    {
        return {ADBC_STATUS_IO, "Malformed SCRAM login response"};
    }

    bool isTokenByte(unsigned char byte)
    {
        return byte >= 33 && byte <= 126;
    }

    LoginResult parseToken(const std::string & body)
    {
        const auto json = nlohmann::json::parse(body, nullptr, false);
        const auto token = json.find("access_token");
        const auto type = json.find("token_type");
        const auto expires = json.find("expires_in");
        if (token == json.end() || !token->is_string() || type == json.end() || *type != "Bearer" || expires == json.end()
            || !expires->is_number())
            return {malformedReply(), {}, {}};
        const auto & value = token->get_ref<const std::string &>();
        const double seconds = expires->get<double>();
        if (value.empty() || !std::ranges::all_of(value, isTokenByte) || !std::isfinite(seconds) || seconds < 1
            || std::floor(seconds) != seconds)
            return {malformedReply(), {}, {}};

        // An exceptionally long lifetime is refreshed early, without overflowing the clock.
        const auto max_seconds = std::chrono::duration_cast<std::chrono::seconds>(MAX_TRACKED_LIFETIME).count();
        const auto lifetime = static_cast<std::chrono::seconds::rep>(std::min(seconds, static_cast<double>(max_seconds)));
        return {{}, value, std::chrono::seconds(lifetime)};
    }
} // namespace

LoginResult
login(std::string_view username, std::string_view prepared_password, std::string_view nonce, const LoginTransport & post, long timeout_sec)
{
    ScramExchange exchange;
    if (auto status = exchange.start(username, nonce); !status.ok())
        return {std::move(status), {}, {}};
    const std::string client_first = encodeBase64(exchange.firstMessage());
    if (client_first.empty())
        return {{ADBC_STATUS_INTERNAL, "Could not encode the SCRAM client message"}, {}, {}};
    LoginReply first = post(LoginRound::First, std::string(SCHEME) + " data=" + client_first, timeout_sec);
    if (!first.transfer.ok())
        return {std::move(first.transfer), {}, {}};
    if ((first.http_status >= 300 && first.http_status < 400) || first.http_status >= 500 || first.http_status == 0)
        return {unexpectedStatus(first.http_status), {}, {}};

    const auto header = std::string_view(first.challenge);
    const size_t space = header.find_first_of(" \t");
    if (first.http_status != 401 || space != SCHEME.size() || !curl_strnequal(header.data(), SCHEME.data(), SCHEME.size()))
        return {
            {ADBC_STATUS_UNAUTHENTICATED, "Server did not offer SCRAM-SHA-256 login (HTTP " + std::to_string(first.http_status) + ')'},
            {},
            {}};
    const auto challenge = parseAuthFields(header.substr(space + 1));
    if (!challenge)
        return {malformedReply(), {}, {}};
    const auto server_first = decodeCanonicalBase64(challenge->data);
    if (!server_first)
        return {malformedReply(), {}, {}};
    if (auto status = exchange.answer(*server_first, prepared_password); !status.ok())
        return {std::move(status), {}, {}};

    const std::string client_final = encodeBase64(exchange.finalMessage());
    if (client_final.empty())
        return {{ADBC_STATUS_INTERNAL, "Could not encode the SCRAM client message"}, {}, {}};
    LoginReply final
        = post(LoginRound::Final, std::string(SCHEME) + " sid=" + std::string(challenge->sid) + ", data=" + client_final, timeout_sec);
    if (!final.transfer.ok())
        return {std::move(final.transfer), {}, {}};
    if (final.http_status == 401 || final.http_status == 403)
        return {{ADBC_STATUS_UNAUTHENTICATED, "SCRAM credentials rejected (HTTP " + std::to_string(final.http_status) + ')'}, {}, {}};
    if (final.http_status != 200)
        return {unexpectedStatus(final.http_status), {}, {}};
    const auto proof = parseAuthFields(final.authentication_info);
    if (!proof || proof->sid != challenge->sid)
        return {malformedReply(), {}, {}};
    const auto server_final = decodeCanonicalBase64(proof->data);
    if (!server_final)
        return {malformedReply(), {}, {}};
    if (auto status = exchange.verify(*server_final); !status.ok())
        return {std::move(status), {}, {}};
    return parseToken(final.body);
}

Session::Session(std::string username, std::string prepared_password, LoginTransport post)
    : username(std::move(username)), password(std::move(prepared_password)), post(std::move(post))
{
}

Status Session::tokenLocked(std::string & token, long timeout_sec)
{
    using namespace std::chrono;
    if (cached_token.empty() || steady_clock::now() >= refresh_at)
    {
        std::array<uint8_t, 18> random{};
        if (!randomBytes(random))
            return {ADBC_STATUS_INTERNAL, "Could not generate a SCRAM nonce"};
        const std::string nonce = encodeBase64({reinterpret_cast<const char *>(random.data()), random.size()});
        // Use the start of the final request: the token is minted during that round.
        steady_clock::time_point issued_after;
        const LoginTransport timed_post = [&](LoginRound round, const std::string & authorization, long timeout) {
            if (round == LoginRound::Final)
                issued_after = steady_clock::now();
            return post(round, authorization, timeout);
        };
        LoginResult result = login(username, password, nonce, timed_post, timeout_sec);
        if (!result.status.ok())
            return std::move(result.status);
        const auto lifetime = duration_cast<milliseconds>(result.lifetime);
        refresh_at = issued_after + lifetime - std::min(milliseconds(seconds(30)), lifetime / 10);
        cached_token = std::move(result.token);
    }
    token = cached_token;
    return {};
}

Status Session::bearerToken(std::string & token, long timeout_sec)
{
    const std::lock_guard lock(mutex);
    return tokenLocked(token, timeout_sec);
}

Status Session::refreshRejectedToken(std::string & token, long timeout_sec)
{
    const std::lock_guard lock(mutex);
    if (token == cached_token)
        cached_token.clear();
    return tokenLocked(token, timeout_sec);
}

void Session::discardToken(std::string_view used_token)
{
    const std::lock_guard lock(mutex);
    if (used_token == cached_token)
        cached_token.clear();
}

} // namespace firebolt::adbc::native
