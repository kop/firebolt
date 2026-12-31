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

#include "native/Crypto.h"

#include <openssl/base64.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <openssl/sha2.h>

namespace firebolt::adbc::native
{

bool cryptoAvailable()
{
    return true;
}

bool randomBytes(std::span<uint8_t> output)
{
    return RAND_bytes(output.data(), output.size()) == 1;
}

bool sha256(std::string_view input, Sha256Digest & output)
{
    return SHA256(reinterpret_cast<const uint8_t *>(input.data()), input.size(), output.data()) != nullptr;
}

bool hmacSha256(std::string_view key, std::string_view input, Sha256Digest & output)
{
    unsigned int size = 0;
    return HMAC(EVP_sha256(), key.data(), key.size(), reinterpret_cast<const uint8_t *>(input.data()), input.size(), output.data(), &size)
        && size == output.size();
}

bool pbkdf2Sha256(std::string_view password, std::string_view salt, uint32_t iterations, Sha256Digest & output)
{
    return PKCS5_PBKDF2_HMAC(
               password.data(),
               password.size(),
               reinterpret_cast<const uint8_t *>(salt.data()),
               salt.size(),
               iterations,
               EVP_sha256(),
               output.size(),
               output.data())
        == 1;
}

std::string encodeBase64(std::string_view input)
{
    size_t size = 0;
    if (EVP_EncodedLength(&size, input.size()) != 1)
        return {};
    std::string output(size, '\0');
    output.resize(
        EVP_EncodeBlock(reinterpret_cast<uint8_t *>(output.data()), reinterpret_cast<const uint8_t *>(input.data()), input.size()));
    return output;
}

std::optional<std::string> decodeBase64(std::string_view input)
{
    size_t size = 0;
    if (EVP_DecodedLength(&size, input.size()) != 1)
        return std::nullopt;
    std::string output(size, '\0');
    if (EVP_DecodeBase64(
            reinterpret_cast<uint8_t *>(output.data()), &size, size, reinterpret_cast<const uint8_t *>(input.data()), input.size())
        != 1)
        return std::nullopt;
    output.resize(size);
    return output;
}

} // namespace firebolt::adbc::native
