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

#ifdef __cplusplus
extern "C" {
#endif

enum FireboltSaslprepResult
{
    FIREBOLT_SASLPREP_SUCCESS,
    FIREBOLT_SASLPREP_INVALID_UTF8,
    FIREBOLT_SASLPREP_PROHIBITED,
    FIREBOLT_SASLPREP_OOM,
};

// Input is NUL-terminated, with length specified in bytes excluding the NUL.
// On success the caller owns the output and must free it with free().
enum FireboltSaslprepResult firebolt_saslprep(const char * input, int length, char ** output);

#ifdef __cplusplus
}
#endif
