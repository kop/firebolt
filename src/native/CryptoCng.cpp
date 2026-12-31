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

#include <limits>
#include <memory>

#include <windows.h> // Must precede the Windows SDK crypto headers.

#include <bcrypt.h>
#include <wincrypt.h>

namespace firebolt::adbc::native
{

namespace
{
    // CNG's signatures use mutable pointers even for inputs it only reads.
    PUCHAR cngInput(std::string_view input)
    {
        return reinterpret_cast<PUCHAR>(const_cast<char *>(input.data()));
    }

    struct AlgorithmCloser
    {
        void operator()(void * handle) const { BCryptCloseAlgorithmProvider(handle, 0); }
    };

    bool hash(std::string_view key, std::string_view input, Sha256Digest & output, BCRYPT_ALG_HANDLE algorithm)
    {
        return key.size() <= std::numeric_limits<ULONG>::max() && input.size() <= std::numeric_limits<ULONG>::max()
            && BCRYPT_SUCCESS(BCryptHash(
                algorithm,
                cngInput(key),
                static_cast<ULONG>(key.size()),
                cngInput(input),
                static_cast<ULONG>(input.size()),
                output.data(),
                static_cast<ULONG>(output.size())));
    }
} // namespace

bool cryptoAvailable()
{
    return true;
}

bool randomBytes(std::span<uint8_t> output)
{
    return output.size() <= std::numeric_limits<ULONG>::max()
        && BCRYPT_SUCCESS(BCryptGenRandom(nullptr, output.data(), static_cast<ULONG>(output.size()), BCRYPT_USE_SYSTEM_PREFERRED_RNG));
}

bool sha256(std::string_view input, Sha256Digest & output)
{
    return hash({}, input, output, BCRYPT_SHA256_ALG_HANDLE);
}

bool hmacSha256(std::string_view key, std::string_view input, Sha256Digest & output)
{
    return hash(key, input, output, BCRYPT_HMAC_SHA256_ALG_HANDLE);
}

bool pbkdf2Sha256(std::string_view password, std::string_view salt, uint32_t iterations, Sha256Digest & output)
{
    if (password.size() > std::numeric_limits<ULONG>::max() || salt.size() > std::numeric_limits<ULONG>::max())
        return false;
    BCRYPT_ALG_HANDLE provider = nullptr;
    if (!BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&provider, BCRYPT_SHA256_ALGORITHM, nullptr, BCRYPT_ALG_HANDLE_HMAC_FLAG)))
        return false;
    const std::unique_ptr<void, AlgorithmCloser> algorithm(provider);
    return BCRYPT_SUCCESS(BCryptDeriveKeyPBKDF2(
        algorithm.get(),
        cngInput(password),
        static_cast<ULONG>(password.size()),
        cngInput(salt),
        static_cast<ULONG>(salt.size()),
        iterations,
        output.data(),
        static_cast<ULONG>(output.size()),
        0));
}

std::string encodeBase64(std::string_view input)
{
    if (input.empty() || input.size() > std::numeric_limits<DWORD>::max())
        return {};
    constexpr DWORD flags = CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF;
    const auto * bytes = reinterpret_cast<const BYTE *>(input.data());
    const auto length = static_cast<DWORD>(input.size());
    DWORD size = 0;
    if (!CryptBinaryToStringA(bytes, length, flags, nullptr, &size))
        return {};
    std::string output(size, '\0');
    if (!CryptBinaryToStringA(bytes, length, flags, output.data(), &size))
        return {};
    output.resize(size);
    return output;
}

std::optional<std::string> decodeBase64(std::string_view input)
{
    if (input.empty())
        return std::string();
    if (input.size() > std::numeric_limits<DWORD>::max())
        return std::nullopt;
    const auto length = static_cast<DWORD>(input.size());
    DWORD size = 0;
    if (!CryptStringToBinaryA(input.data(), length, CRYPT_STRING_BASE64, nullptr, &size, nullptr, nullptr))
        return std::nullopt;
    std::string output(size, '\0');
    if (!CryptStringToBinaryA(input.data(), length, CRYPT_STRING_BASE64, reinterpret_cast<BYTE *>(output.data()), &size, nullptr, nullptr))
        return std::nullopt;
    output.resize(size);
    return output;
}

} // namespace firebolt::adbc::native
