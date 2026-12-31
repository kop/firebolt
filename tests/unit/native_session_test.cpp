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

#include <thread>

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
    const auto transport = [&](LoginRound round, const std::string & authorization, long timeout_sec) -> LoginReply {
        EXPECT_EQ(timeout_sec, 3);
        if (++requests == 1)
        {
            EXPECT_EQ(round, LoginRound::First);
            EXPECT_EQ(authorization, "SCRAM-SHA-256 data=" + encodeBase64("n,,n=user,r=rOprNGfwEbeRWgbNEkqO"));
            return {{}, 401, "sCrAm-ShA-256 sid=session-id, data=" + encodeBase64(first), {}, {}};
        }
        EXPECT_EQ(round, LoginRound::Final);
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

namespace
{

struct ScramServer
{
    int rounds = 0;
    int expires_in = 30;
    bool bad_proof = false;
    bool wrong_sid = false;
    std::string client_first;
    std::string server_first;

    LoginReply respond(LoginRound round, const std::string & authorization, long timeout_sec)
    {
        EXPECT_EQ(timeout_sec, 3);
        ++rounds;
        constexpr std::string_view salt = "test salt";
        constexpr std::string_view first_prefix = "SCRAM-SHA-256 data=";
        constexpr std::string_view final_prefix = "SCRAM-SHA-256 sid=session-id, data=";
        constexpr std::string_view message_prefix = "n,,n=user,r=";
        if (round == LoginRound::First)
        {
            if (!authorization.starts_with(first_prefix))
                return badRequest();
            const auto message = decodeBase64(std::string_view(authorization).substr(first_prefix.size()));
            if (!message || !message->starts_with(message_prefix))
                return badRequest();
            client_first = message->substr(3);
            server_first = "r=" + message->substr(message_prefix.size()) + "-server,s=" + encodeBase64(salt) + ",i=4096";
            return {{}, 401, "SCRAM-SHA-256 sid=session-id, data=" + encodeBase64(server_first), {}, {}};
        }
        if (!authorization.starts_with(final_prefix))
            return badRequest();
        const auto message = decodeBase64(std::string_view(authorization).substr(final_prefix.size()));
        const auto proof_at = message ? message->find(",p=") : std::string::npos;
        if (proof_at == std::string::npos)
            return badRequest();
        const std::string transcript = client_first + ',' + server_first + ',' + message->substr(0, proof_at);
        const auto client_proof = decodeBase64(std::string_view(*message).substr(proof_at + 3));
        Sha256Digest salted{}, client_key{}, stored_key{}, client_signature{}, server_key{}, server_signature{};
        if (!client_proof || !pbkdf2Sha256("pencil", salt, 4096, salted) || !hmacSha256(asBytes(salted), "Client Key", client_key)
            || !sha256(asBytes(client_key), stored_key) || !hmacSha256(asBytes(stored_key), transcript, client_signature)
            || !hmacSha256(asBytes(salted), "Server Key", server_key) || !hmacSha256(asBytes(server_key), transcript, server_signature))
            return badRequest();
        for (size_t index = 0; index < client_key.size(); ++index)
            client_key[index] ^= client_signature[index];
        if (*client_proof != asBytes(client_key))
            return badRequest();
        if (bad_proof)
            server_signature.front() ^= 1;
        const std::string sid = wrong_sid ? "other" : "session-id";
        return {
            {},
            200,
            {},
            "sid=" + sid + ", data=" + encodeBase64("v=" + encodeBase64(asBytes(server_signature))),
            "{\"access_token\":\"token-" + std::to_string(rounds)
                + "\",\"token_type\":\"Bearer\",\"expires_in\":" + std::to_string(expires_in) + '}'};
    }

    static LoginReply badRequest()
    {
        ADD_FAILURE() << "Unexpected SCRAM request";
        return {{ADBC_STATUS_INTERNAL, "Unexpected SCRAM request"}, 0, {}, {}, {}};
    }
};

class NativeSessionCacheTest : public testing::Test
{
protected:
    void SetUp() override
    {
        if (!cryptoAvailable())
            GTEST_SKIP() << "Driver built without TLS";
    }

    ScramServer server;
    Session session{"user", "pencil", [this](LoginRound round, const std::string & authorization, long timeout_sec) {
                        return server.respond(round, authorization, timeout_sec);
                    }};
    std::string token;
};

} // namespace

TEST_F(NativeSessionCacheTest, ReusesTokenAndRefreshesAfterRejection)
{
    ASSERT_TRUE(session.bearerToken(token, 3).ok());
    EXPECT_EQ(token, "token-2");
    ASSERT_TRUE(session.bearerToken(token, 3).ok());
    EXPECT_EQ(token, "token-2");
    EXPECT_EQ(server.rounds, 2);
    std::string stale = token;
    ASSERT_TRUE(session.refreshRejectedToken(token, 3).ok());
    EXPECT_EQ(token, "token-4");
    ASSERT_TRUE(session.refreshRejectedToken(stale, 3).ok());
    EXPECT_EQ(stale, token);
    EXPECT_EQ(server.rounds, 4);
}

TEST_F(NativeSessionCacheTest, RefreshesExpiredToken)
{
    server.expires_in = 1;
    ASSERT_TRUE(session.bearerToken(token, 3).ok());
    EXPECT_EQ(token, "token-2");
    std::this_thread::sleep_for(std::chrono::seconds(1));
    ASSERT_TRUE(session.bearerToken(token, 3).ok());
    EXPECT_EQ(token, "token-4");
}

TEST_F(NativeSessionCacheTest, NeverCachesUnverifiedToken)
{
    server.bad_proof = true;
    EXPECT_EQ(session.bearerToken(token, 3).code, ADBC_STATUS_UNAUTHENTICATED);
    EXPECT_TRUE(token.empty());
    server.bad_proof = false;
    server.wrong_sid = true;
    EXPECT_EQ(session.bearerToken(token, 3).code, ADBC_STATUS_IO);
    EXPECT_TRUE(token.empty());
    server.wrong_sid = false;
    server.expires_in = 0;
    EXPECT_EQ(session.bearerToken(token, 3).code, ADBC_STATUS_IO);
    EXPECT_TRUE(token.empty());
    server.expires_in = 30;
    ASSERT_TRUE(session.bearerToken(token, 3).ok());
    EXPECT_EQ(token, "token-8");
}
