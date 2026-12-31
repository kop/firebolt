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

#include "native/Scram.h"

#include <algorithm>
#include <charconv>
#include <cstdlib>
#include <memory>

extern "C" {
#include "common/saslprep.h"
int firebolt_saslprep_valid_utf8(const char * text, int size);
}

namespace firebolt::adbc::native
{

namespace
{
    constexpr size_t MAX_CLIENT_MESSAGE = 900;
    constexpr size_t MAX_SERVER_FIRST = 2048;
    constexpr size_t MAX_SALT = 1024;
    constexpr size_t MAX_NON_ASCII_PASSWORD = 4096;
    constexpr std::string_view GS2_HEADER = "n,,";

    Status malformedChallenge()
    {
        return {ADBC_STATUS_IO, "Malformed SCRAM challenge"};
    }

    bool isAscii(unsigned char byte)
    {
        return byte < 128;
    }

    bool isNonceByte(unsigned char byte)
    {
        return byte >= 33 && byte <= 126 && byte != ',';
    }

    bool isAttributeName(unsigned char byte)
    {
        return (byte >= 'a' && byte <= 'z') || (byte >= 'A' && byte <= 'Z');
    }

    std::string escapeName(std::string_view username)
    {
        std::string escaped;
        for (char byte : username)
        {
            if (byte == '=')
                escaped += "=3D";
            else if (byte == ',')
                escaped += "=2C";
            else
                escaped += byte;
        }
        return escaped;
    }

    // SCRAM attributes are single ASCII letters followed by '=' and a value.
    // Preserve the original message for the transcript, including extensions.
    bool parseAttributes(std::string_view message, std::array<std::string_view, 128> & attributes)
    {
        for (;;)
        {
            const size_t comma = message.find(',');
            const std::string_view field = message.substr(0, comma);
            if (field.size() < 3 || field[1] != '=')
                return false;
            const auto name = static_cast<unsigned char>(field[0]);
            if (!isAttributeName(name) || !attributes[name].empty() || field.find('\0') != std::string_view::npos)
                return false;
            attributes[name] = field.substr(2);
            if (comma == std::string_view::npos)
                return true;
            message.remove_prefix(comma + 1);
        }
    }

    bool equalSignature(const Sha256Digest & expected, std::string_view actual)
    {
        if (actual.size() != expected.size())
            return false;
        // Volatile keeps every byte comparison observable, even with optimization.
        volatile unsigned int difference = 0;
        for (size_t index = 0; index < expected.size(); ++index)
            difference = difference | (expected[index] ^ static_cast<unsigned char>(actual[index]));
        return difference == 0;
    }
} // namespace

Status preparePassword(std::string_view password, std::string & prepared)
{
    if (password.empty() || password.find('\0') != std::string_view::npos)
        return {ADBC_STATUS_INVALID_ARGUMENT, "SCRAM password is empty or contains a NUL byte"};
    if (std::ranges::all_of(password, isAscii))
    {
        prepared = password;
        return {};
    }
    if (password.size() > MAX_NON_ASCII_PASSWORD)
        return {ADBC_STATUS_INVALID_ARGUMENT, "Non-ASCII SCRAM passwords may be at most 4096 bytes"};
    // pg_saslprep's verifier assumes a multibyte sequence fits in the buffer.
    if (!firebolt_saslprep_valid_utf8(password.data(), static_cast<int>(password.size())))
        return {ADBC_STATUS_INVALID_ARGUMENT, "SCRAM password is not valid UTF-8"};
    char * raw = nullptr;
    const auto result = pg_saslprep(std::string(password).c_str(), &raw);
    const std::unique_ptr<char, decltype(&std::free)> output(raw, &std::free);
    if (result == SASLPREP_OOM)
        return {ADBC_STATUS_INTERNAL, "Could not allocate memory for SASLprep"};
    if (result != SASLPREP_SUCCESS)
        return {ADBC_STATUS_INVALID_ARGUMENT, "SCRAM password is not accepted by SASLprep"};
    prepared = output.get();
    return {};
}

std::optional<std::string> decodeCanonicalBase64(std::string_view text)
{
    auto decoded = decodeBase64(text);
    if (!decoded || encodeBase64(*decoded) != text)
        return std::nullopt;
    return decoded;
}

Status ScramExchange::start(std::string_view username, std::string_view nonce)
{
    if (username.empty() || username.size() > 255 || username.find('\0') != std::string_view::npos)
        return {ADBC_STATUS_INVALID_ARGUMENT, "SCRAM username must contain 1 to 255 bytes without NUL"};
    if (nonce.empty() || !std::ranges::all_of(nonce, isNonceByte))
        return {ADBC_STATUS_INTERNAL, "Invalid client SCRAM nonce"};
    first_message = std::string(GS2_HEADER) + "n=" + escapeName(username) + ",r=" + std::string(nonce);
    if (first_message.size() > MAX_CLIENT_MESSAGE)
        return {ADBC_STATUS_INVALID_ARGUMENT, "SCRAM client-first message is too long"};
    client_nonce = nonce;
    final_message.clear();
    return {};
}

Status ScramExchange::answer(std::string_view server_first, std::string_view prepared_password)
{
    final_message.clear();
    std::array<std::string_view, 128> attributes{};
    if (first_message.empty() || server_first.size() > MAX_SERVER_FIRST || !parseAttributes(server_first, attributes)
        || !attributes['m'].empty())
        return malformedChallenge();
    const auto nonce = attributes['r'];
    if (nonce.size() <= client_nonce.size() || !nonce.starts_with(client_nonce) || !std::ranges::all_of(nonce, isNonceByte))
        return malformedChallenge();
    const auto salt = decodeCanonicalBase64(attributes['s']);
    if (!salt || salt->empty() || salt->size() > MAX_SALT)
        return malformedChallenge();
    const auto iteration_text = attributes['i'];
    if (iteration_text.empty() || iteration_text.front() == '0')
        return malformedChallenge();
    uint32_t iterations = 0;
    const char * end = iteration_text.data() + iteration_text.size();
    const auto parsed = std::from_chars(iteration_text.data(), end, iterations);
    if (parsed.ec != std::errc() || parsed.ptr != end || iterations < 4096 || iterations > 1'000'000)
        return malformedChallenge();

    const std::string without_proof = "c=biws,r=" + std::string(nonce);
    constexpr size_t proof_suffix_size = 3 + 44; // ",p=" plus Base64 of a SHA-256 digest.
    if (without_proof.size() + proof_suffix_size > MAX_CLIENT_MESSAGE)
        return malformedChallenge();
    const std::string transcript = first_message.substr(GS2_HEADER.size()) + ',' + std::string(server_first) + ',' + without_proof;
    Sha256Digest salted_password{}, client_key{}, stored_key{}, client_signature{}, server_key{};
    if (!pbkdf2Sha256(prepared_password, *salt, iterations, salted_password)
        || !hmacSha256(asBytes(salted_password), "Client Key", client_key) || !sha256(asBytes(client_key), stored_key)
        || !hmacSha256(asBytes(stored_key), transcript, client_signature) || !hmacSha256(asBytes(salted_password), "Server Key", server_key)
        || !hmacSha256(asBytes(server_key), transcript, server_signature))
        return {ADBC_STATUS_INTERNAL, "SCRAM cryptographic operation failed"};

    for (size_t index = 0; index < client_key.size(); ++index)
        client_key[index] ^= client_signature[index];
    const std::string proof = encodeBase64(asBytes(client_key));
    if (proof.empty())
        return {ADBC_STATUS_INTERNAL, "Could not encode the SCRAM client proof"};
    final_message = without_proof + ",p=" + proof;
    return {};
}

Status ScramExchange::verify(std::string_view server_final) const
{
    std::array<std::string_view, 128> attributes{};
    if (final_message.empty() || server_final.size() > 256 || !parseAttributes(server_final, attributes))
        return {ADBC_STATUS_IO, "Malformed SCRAM server proof"};
    if (!attributes['e'].empty())
        return {ADBC_STATUS_UNAUTHENTICATED, "SCRAM server rejected authentication"};
    if (!server_final.starts_with("v=") || server_final.find(',') != std::string_view::npos)
        return {ADBC_STATUS_IO, "Malformed SCRAM server proof"};
    const auto signature = decodeCanonicalBase64(attributes['v']);
    if (!signature || signature->size() != server_signature.size())
        return {ADBC_STATUS_IO, "Malformed SCRAM server proof"};
    if (!equalSignature(server_signature, *signature))
        return {ADBC_STATUS_UNAUTHENTICATED, "SCRAM server proof did not match"};
    return {};
}

} // namespace firebolt::adbc::native
