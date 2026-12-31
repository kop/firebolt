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

#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>

namespace firebolt::adbc::native
{

using Sha256Digest = std::array<uint8_t, 32>;

inline std::string_view asBytes(const Sha256Digest & digest)
{
    return {reinterpret_cast<const char *>(digest.data()), digest.size()};
}

bool cryptoAvailable();
bool randomBytes(std::span<uint8_t> output);
bool sha256(std::string_view input, Sha256Digest & output);
bool hmacSha256(std::string_view key, std::string_view input, Sha256Digest & output);
bool pbkdf2Sha256(std::string_view password, std::string_view salt, uint32_t iterations, Sha256Digest & output);
std::string encodeBase64(std::string_view input);
std::optional<std::string> decodeBase64(std::string_view input);

} // namespace firebolt::adbc::native
