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

#include "Status.h"
#include "native/Crypto.h"

namespace firebolt::adbc::native
{

Status preparePassword(std::string_view password, std::string & prepared);
std::optional<std::string> decodeCanonicalBase64(std::string_view text);

// SCRAM-SHA-256 without channel binding (RFC 5802 and RFC 7677).
class ScramExchange
{
public:
    Status start(std::string_view username, std::string_view nonce);
    Status answer(std::string_view server_first, std::string_view prepared_password);
    Status verify(std::string_view server_final) const;

    const std::string & firstMessage() const { return first_message; }
    const std::string & finalMessage() const { return final_message; }

private:
    std::string client_nonce;
    std::string first_message;
    std::string final_message;
    Sha256Digest server_signature{};
};

} // namespace firebolt::adbc::native
