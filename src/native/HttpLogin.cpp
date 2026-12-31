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

#include "native/HttpLogin.h"
#include "TlsConfig.h"

#include <algorithm>
#include <memory>

namespace firebolt::adbc::native
{

namespace
{
    size_t collectBody(char * data, size_t size, size_t count, void * userdata)
    {
        constexpr size_t max_login_body = 32 * 1024;
        auto & body = *static_cast<std::string *>(userdata);
        const size_t bytes = size * count;
        if (bytes > max_login_body - body.size())
            return 0;
        try
        {
            body.append(data, bytes);
        }
        catch (...)
        {
            return 0;
        }
        return bytes;
    }

    bool readHeader(CURL * handle, const char * name, std::string & value)
    {
        struct curl_header * header = nullptr;
        const CURLHcode result = curl_easy_header(handle, name, 0, CURLH_HEADER, -1, &header);
        if (result != CURLHE_OK)
            return result == CURLHE_MISSING || result == CURLHE_NOHEADERS;
        if (header->amount != 1 || std::string_view(header->value).size() > 8192)
            return false;
        value = header->value;
        return true;
    }

    struct HttpsLogin
    {
        std::string url;
        std::string ca_bundle_path;
        LoginReply operator()(const std::string & authorization, long timeout_sec) const
        {
            LoginReply reply;
            const std::unique_ptr<CURL, decltype(&curl_easy_cleanup)> handle(curl_easy_init(), &curl_easy_cleanup);
            const std::string auth_header = "Authorization: " + authorization;
            const std::unique_ptr<curl_slist, decltype(&curl_slist_free_all)> headers(
                curl_slist_append(nullptr, auth_header.c_str()), &curl_slist_free_all);
            if (!handle || !headers)
            {
                reply.transfer = {ADBC_STATUS_INTERNAL, "Could not allocate SCRAM login request"};
                return reply;
            }
            auto * easy = handle.get();
            const long timeout = timeout_sec > 0 ? std::min(30L, timeout_sec) : 30L;
            if (curl_easy_setopt(easy, CURLOPT_URL, url.c_str()) != CURLE_OK
                || curl_easy_setopt(easy, CURLOPT_PROTOCOLS_STR, "https") != CURLE_OK
                || curl_easy_setopt(easy, CURLOPT_FOLLOWLOCATION, 0L) != CURLE_OK
                || curl_easy_setopt(easy, CURLOPT_NOSIGNAL, 1L) != CURLE_OK || curl_easy_setopt(easy, CURLOPT_TIMEOUT, timeout) != CURLE_OK
                || curl_easy_setopt(easy, CURLOPT_POSTFIELDSIZE, 0L) != CURLE_OK
                || curl_easy_setopt(easy, CURLOPT_POSTFIELDS, "") != CURLE_OK
                || curl_easy_setopt(easy, CURLOPT_HTTPHEADER, headers.get()) != CURLE_OK
                || curl_easy_setopt(easy, CURLOPT_WRITEFUNCTION, collectBody) != CURLE_OK
                || curl_easy_setopt(easy, CURLOPT_WRITEDATA, &reply.body) != CURLE_OK || applyTlsOptions(easy, ca_bundle_path) != CURLE_OK)
            {
                reply.transfer = {ADBC_STATUS_IO, "Could not configure SCRAM login request"};
                return reply;
            }

            const CURLcode result = curl_easy_perform(easy);
            if (result != CURLE_OK)
            {
                reply.transfer = {ADBC_STATUS_IO, std::string("SCRAM login transport failed: ") + curl_easy_strerror(result)};
                return reply;
            }
            curl_easy_getinfo(easy, CURLINFO_RESPONSE_CODE, &reply.http_status);
            if ((reply.http_status == 401 && !readHeader(easy, "WWW-Authenticate", reply.challenge))
                || (reply.http_status == 200 && !readHeader(easy, "Authentication-Info", reply.authentication_info)))
                reply.transfer = {ADBC_STATUS_IO, "Malformed SCRAM login headers"};
            return reply;
        }
    };
} // namespace

LoginTransport makeLoginTransport(std::string url, std::string ca_bundle_path)
{
    return HttpsLogin{std::move(url), std::move(ca_bundle_path)};
}

} // namespace firebolt::adbc::native
