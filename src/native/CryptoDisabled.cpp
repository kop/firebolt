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

namespace firebolt::adbc::native
{

bool cryptoAvailable()
{
    return false;
}

bool randomBytes(std::span<uint8_t>)
{
    return false;
}

bool sha256(std::string_view, Sha256Digest &)
{
    return false;
}

bool hmacSha256(std::string_view, std::string_view, Sha256Digest &)
{
    return false;
}

bool pbkdf2Sha256(std::string_view, std::string_view, uint32_t, Sha256Digest &)
{
    return false;
}

std::string encodeBase64(std::string_view)
{
    return {};
}

std::optional<std::string> decodeBase64(std::string_view)
{
    return std::nullopt;
}

} // namespace firebolt::adbc::native
