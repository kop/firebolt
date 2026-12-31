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

int firebolt_saslprep_valid_utf8(const char * text, int size)
{
    return pg_encoding_verifymbstr(PG_UTF8, text, size) == size;
}
