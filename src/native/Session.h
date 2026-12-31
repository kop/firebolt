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

#include "native/Scram.h"

#include <chrono>
#include <functional>
#include <mutex>

namespace firebolt::adbc::native
{

struct LoginReply
{
    Status transfer;
    long http_status = 0;
    std::string challenge;
    std::string authentication_info;
    std::string body;
};

enum class LoginRound
{
    First,
    Final,
};

using LoginTransport = std::function<LoginReply(LoginRound round, const std::string & authorization, long timeout_sec)>;

struct LoginResult
{
    Status status;
    std::string token;
    std::chrono::seconds lifetime{};
};

LoginResult
login(std::string_view username, std::string_view prepared_password, std::string_view nonce, const LoginTransport & post, long timeout_sec);

// One session per database, shared by its connections. Login runs under the
// mutex, so simultaneous refreshes share the result of a successful login.
class Session
{
public:
    Session(std::string username, std::string prepared_password, LoginTransport post);
    Status bearerToken(std::string & token, long timeout_sec);
    Status refreshRejectedToken(std::string & token, long timeout_sec);
    void discardToken(std::string_view used_token);

private:
    // Called only with mutex held.
    Status tokenLocked(std::string & token, long timeout_sec);

    std::mutex mutex;
    std::string username;
    std::string password;
    LoginTransport post;
    std::string cached_token;
    std::chrono::steady_clock::time_point refresh_at;
};

} // namespace firebolt::adbc::native
