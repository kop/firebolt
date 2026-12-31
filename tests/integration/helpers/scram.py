# Copyright (c) 2026 ADBC Drivers Contributors
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#         http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Independent RFC 5802/7677 proof calculation for test users with ASCII passwords."""

import base64
import hashlib
import hmac


def b64(data):
    return base64.b64encode(data).decode("ascii")


def unb64(data):
    return base64.b64decode(data, validate=True)


def fields(text):
    return dict(field.strip().split("=", 1) for field in text.split(","))


def keys(password, salt, iterations):
    salted = hashlib.pbkdf2_hmac("sha256", password.encode("ascii"), salt, iterations)
    client = hmac.digest(salted, b"Client Key", "sha256")
    return (
        client,
        hashlib.sha256(client).digest(),
        hmac.digest(salted, b"Server Key", "sha256"),
    )


def proofs(password, salt, iterations, first, challenge, final):
    client, stored, server = keys(password, salt, iterations)
    transcript = f"{first},{challenge},{final}".encode()
    signature = hmac.digest(stored, transcript, "sha256")
    proof = bytes(key ^ byte for key, byte in zip(client, signature, strict=True))
    return b64(proof), b64(hmac.digest(server, transcript, "sha256"))
