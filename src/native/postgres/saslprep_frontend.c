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

#include "postgres_fe.h"

#include "saslprep_frontend.h"

#include "common/saslprep.h"
#include "common/string.h"
#include "mb/pg_wchar.h"

// The only function SASLprep needs from PostgreSQL's common/string.c.
bool pg_is_ascii(const char * text)
{
    for (; *text; ++text)
    {
        if (IS_HIGHBIT_SET(*text))
            return false;
    }
    return true;
}

enum FireboltSaslprepResult firebolt_saslprep(const char * input, int length, char ** output)
{
    // pg_saslprep's verifier assumes the whole multibyte sequence fits.
    *output = NULL;
    if (pg_encoding_verifymbstr(PG_UTF8, input, length) != length)
        return FIREBOLT_SASLPREP_INVALID_UTF8;
    switch (pg_saslprep(input, output))
    {
        case SASLPREP_SUCCESS:
            return FIREBOLT_SASLPREP_SUCCESS;
        case SASLPREP_INVALID_UTF8:
            return FIREBOLT_SASLPREP_INVALID_UTF8;
        case SASLPREP_OOM:
            return FIREBOLT_SASLPREP_OOM;
        case SASLPREP_PROHIBITED:
            return FIREBOLT_SASLPREP_PROHIBITED;
    }
    return FIREBOLT_SASLPREP_PROHIBITED;
}
