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

// Minimal configuration for the PostgreSQL 16.4 frontend sources used by SASLprep.
#define BLCKSZ 8192
#define XLOG_BLCKSZ 8192
#define HAVE_LONG_LONG_INT_64 1
#define INT64_MODIFIER "ll"
#define PG_PRINTF_ATTRIBUTE printf
#define PG_USE_STDBOOL 1
#define pg_restrict __restrict
#define HAVE_SOCKLEN_T 1
#define HAVE_DECL_STRNLEN 1

#ifdef __APPLE__
#    define HAVE_DECL_STRLCAT 1
#    define HAVE_DECL_STRLCPY 1
#endif
