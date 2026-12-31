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

#include <gtest/gtest.h>

#include "native/Session.h"

using namespace firebolt::adbc::native;

TEST(NativeSessionTest, ExchangesRfcProofsBeforeAcceptingToken)
{
    if (!cryptoAvailable())
        GTEST_SKIP() << "Driver built without TLS";
    const std::string_view nonce = "rOprNGfwEbeRWgbNEkqO";
    const std::string_view first = "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096";
    const std::string_view final = "v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=";
    const std::string_view expected_client_final
        = "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=";
    int requests = 0;
    const auto transport = [&](const std::string & authorization, long timeout_sec) -> LoginReply {
        EXPECT_EQ(timeout_sec, 3);
        if (++requests == 1)
        {
            EXPECT_EQ(authorization, "SCRAM-SHA-256 data=" + encodeBase64("n,,n=user,r=rOprNGfwEbeRWgbNEkqO"));
            return {{}, 401, "SCRAM-SHA-256 sid=session-id, data=" + encodeBase64(first), {}, {}};
        }
        EXPECT_EQ(authorization, "SCRAM-SHA-256 sid=session-id, data=" + encodeBase64(expected_client_final));
        return {
            {}, 200, {}, "sid=session-id, data=" + encodeBase64(final), R"({"access_token":"token","token_type":"Bearer","expires_in":5})"};
    };
    const auto result = login("user", "pencil", nonce, transport, 3);
    EXPECT_TRUE(result.status.ok()) << result.status.message;
    EXPECT_EQ(requests, 2);
    EXPECT_EQ(result.token, "token");
    EXPECT_EQ(result.lifetime, std::chrono::seconds(5));
}
