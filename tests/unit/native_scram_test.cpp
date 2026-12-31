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

#include "native/Scram.h"

using namespace firebolt::adbc::native;

namespace
{

constexpr std::string_view kNonce = "rOprNGfwEbeRWgbNEkqO";
constexpr std::string_view kServerFirst = "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096";
// The published example has a lowercase 'b'; recomputing the proof gives 'B'.
constexpr std::string_view kServerFinal = "v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=";

class NativeScramTest : public testing::Test
{
    void SetUp() override
    {
        if (!cryptoAvailable())
            GTEST_SKIP() << "Driver built without TLS";
    }
};

} // namespace

TEST_F(NativeScramTest, Rfc7677)
{
    ScramExchange exchange;
    ASSERT_TRUE(exchange.start("user", kNonce).ok());
    EXPECT_EQ(exchange.firstMessage(), "n,,n=user,r=rOprNGfwEbeRWgbNEkqO");
    ASSERT_TRUE(exchange.answer(kServerFirst, "pencil").ok());
    EXPECT_EQ(
        exchange.finalMessage(),
        "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=");
    const auto verified = exchange.verify(kServerFinal);
    EXPECT_TRUE(verified.ok()) << verified.message;
    EXPECT_EQ(exchange.verify("v=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=").code, ADBC_STATUS_UNAUTHENTICATED);
    EXPECT_EQ(exchange.verify("e=invalid-proof").code, ADBC_STATUS_UNAUTHENTICATED);
    EXPECT_EQ(exchange.verify(std::string(kServerFinal) + ",e=invalid-proof").code, ADBC_STATUS_UNAUTHENTICATED);
    EXPECT_EQ(exchange.verify(std::string(kServerFinal) + ",x=other").code, ADBC_STATUS_IO);
    EXPECT_EQ(exchange.verify("v=YQ==").code, ADBC_STATUS_IO);
}

TEST_F(NativeScramTest, EscapesNameAndRejectsInvalidChallenge)
{
    ScramExchange exchange;
    ASSERT_TRUE(exchange.start("hi=there,friend", "nonce").ok());
    EXPECT_EQ(exchange.firstMessage(), "n,,n=hi=3Dthere=2Cfriend,r=nonce");

    for (const char * message : {
             "r=nonce,s=YQ==,i=4096",
             "r=unrelated,s=YQ==,i=4096",
             "r=nonce-next,r=nonce-next,s=YQ==,i=4096",
             "r=nonce-next,s=YR==,i=4096",
             "r=nonce-next,s=,i=4096",
             "r=nonce-next,s=YQ==,i=4095",
             "r=nonce-next,s=YQ==,i=1000001",
             "r=nonce-next,s=YQ==,i=+4096",
             "r=nonce-next,s=YQ==,i=4096.0",
             "r=nonce-next,s=YQ==,i=4096,m=extension",
             "r=nonce-next,s=YQ==,i=4096,",
         })
    {
        EXPECT_EQ(exchange.answer(message, "pencil").code, ADBC_STATUS_IO) << message;
    }
}

TEST_F(NativeScramTest, LargeIterationCountAndPassword)
{
    Sha256Digest digest{};
    ASSERT_TRUE(pbkdf2Sha256(std::string(100, 'x'), "salt", 1'000'000, digest));
    EXPECT_EQ(encodeBase64(asBytes(digest)), "5e3LLlb2hQYuuQB0UhYexBBf6YY2XJme/zT1VOQISME=");
}

TEST_F(NativeScramTest, RandomBytesFillsNonceBuffers)
{
    std::array<uint8_t, 18> first{};
    std::array<uint8_t, 18> second{};
    ASSERT_TRUE(randomBytes(first));
    ASSERT_TRUE(randomBytes(second));
    EXPECT_NE(first, second);
}

TEST(NativePasswordTest, PreparesOrPreservesPasswordBytes)
{
    std::string prepared;
    ASSERT_TRUE(preparePassword("full\xc2\xa0width\xe2\x85\xa8\xc2\xad", prepared).ok());
    EXPECT_EQ(prepared, "full widthIX");
    EXPECT_EQ(preparePassword("", prepared).code, ADBC_STATUS_INVALID_ARGUMENT);
    for (const auto & password :
         {std::string("x\0y", 3),
          std::string("\xf0"),
          std::string("\xee\x80\x80"),
          std::string(4096, 'x') + "\xc2\xa0",
          std::string(4097, 'x')})
    {
        ASSERT_TRUE(preparePassword(password, prepared).ok());
        EXPECT_EQ(prepared, password);
    }
}
