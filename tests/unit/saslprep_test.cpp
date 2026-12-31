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

#include "native/postgres/saslprep_frontend.h"

#include <cstdlib>
#include <cstring>
#include <memory>

namespace
{

void expectPrepared(const char * input, const char * expected)
{
    char * raw_output = nullptr;
    const auto result = firebolt_saslprep(input, static_cast<int>(std::strlen(input)), &raw_output);
    const std::unique_ptr<char, decltype(&std::free)> output(raw_output, &std::free);
    ASSERT_EQ(result, FIREBOLT_SASLPREP_SUCCESS);
    EXPECT_STREQ(output.get(), expected);
}

void expectRejected(const char * input, FireboltSaslprepResult expected)
{
    char * raw_output = nullptr;
    EXPECT_EQ(firebolt_saslprep(input, static_cast<int>(std::strlen(input)), &raw_output), expected);
    EXPECT_EQ(raw_output, nullptr);
    std::free(raw_output);
}

} // namespace

TEST(SaslprepTest, AsciiPassesUnchanged)
{
    expectPrepared("pencil", "pencil");
}

TEST(SaslprepTest, MapsSpaceAndSoftHyphenAndNormalizesRomanNumeral)
{
    // U+00A0 becomes a space, U+2168 becomes IX, and U+00AD is removed.
    expectPrepared("full\xc2\xa0width\xe2\x85\xa8\xc2\xad", "full widthIX");
}

TEST(SaslprepTest, RejectsMixedBidi)
{
    expectRejected("\xd8\xa7latin\xd8\xa7", FIREBOLT_SASLPREP_PROHIBITED); // ASCII between two U+0627 characters.
}

TEST(SaslprepTest, RejectsUnassignedCodePoints)
{
    expectRejected("\xf0\x9f\x98\x80", FIREBOLT_SASLPREP_PROHIBITED); // U+1F600.
    expectRejected("\xea\x9f\xb8", FIREBOLT_SASLPREP_PROHIBITED); // U+A7F8.
}

TEST(SaslprepTest, RejectsPrivateUseCodePoint)
{
    expectRejected("\xee\x80\x80", FIREBOLT_SASLPREP_PROHIBITED); // U+E000.
}

TEST(SaslprepTest, RejectsInvalidUtf8)
{
    expectRejected("\xff", FIREBOLT_SASLPREP_INVALID_UTF8);
}
