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

import concurrent.futures
import json
import secrets
import threading
import time
from contextlib import contextmanager

import adbc_driver_manager as adbc
import pyarrow as pa
import pytest
from adbc_driver_manager import dbapi
from conftest import ADBC_DRIVER_PATH
from helpers.mock_firebolt_server import Disconnect, MockFireboltServer
from helpers.scram import b64, fields, proofs, unb64


class ScramServer:
    def __init__(self):
        self.password = secrets.token_urlsafe(20)
        self.salt = secrets.token_bytes(24)
        self.ttl = 30
        self.exchanges = {}
        self.logins = 0
        self.current_token = None
        self.issued_at = None
        self.query_tokens = []
        self.reject_query = False
        self.query_challenge = "Bearer"
        self.reject_login = False
        self.bad_proof = False
        self.no_offer = False
        self.repeat_login_challenge = None
        self.close_query = False
        self.redirect = False
        self.close_upload = False
        self.reject_upload = False
        self.interrupt_upload_response = False
        self.interrupted_uploads = 0
        self.uploads = []
        self.lock = threading.Lock()

    def respond(self, method, path, headers, body):
        with self.lock:
            if body is None:
                if self.close_query and path != "/auth/session":
                    self.close_query = False
                    return (0, b"", [])
                if headers.get("Content-Type", "").startswith("multipart/form-data"):
                    if self.close_upload:
                        self.close_upload = False
                        self.interrupted_uploads += 1
                        return (0, b"", [])
                    if self.reject_upload:
                        self.reject_upload = False
                        self.current_token = None
                        return (401, b"", [("WWW-Authenticate", "Bearer")])
                return None
            assert method == "POST"
            assert len(headers.get_all("Authorization", [])) == 1
            authorization = headers["Authorization"]
            if path == "/auth/session":
                assert body == b"" and headers["Content-Length"] == "0"
                return self.login(authorization)
            self.query_tokens.append(authorization)
            if self.reject_query or authorization != f"Bearer {self.current_token}":
                headers = (
                    [("WWW-Authenticate", self.query_challenge)]
                    if self.query_challenge
                    else []
                )
                return (401, b"token rejected", headers)
            if headers.get("Content-Type", "").startswith("multipart/form-data"):
                self.uploads.append(body)
                if self.interrupt_upload_response:
                    return (200, b"", [], [b"accepted", Disconnect()])
            return (200, b"", [])

    def login(self, authorization):
        assert authorization.startswith("SCRAM-SHA-256 ")
        params = fields(authorization.removeprefix("SCRAM-SHA-256 "))
        message = unb64(params["data"]).decode()
        assert self.password not in message
        if "sid" not in params:
            self.logins += 1
            if self.repeat_login_challenge == "oversized":
                return (401, b"", [("WWW-Authenticate", "SCRAM-SHA-256 " + "x" * 8192)])
            if self.repeat_login_challenge == "first":
                return (401, b"", [("WWW-Authenticate", "SCRAM-SHA-256")] * 2)
            if self.no_offer:
                return (401, self.password.encode(), [("WWW-Authenticate", "Bearer")])
            if self.redirect:
                return (307, b"", [("Location", "/unexpected")])
            assert message.startswith("n,,n=some=3Dname=2Cother,r=")
            first = message[3:]
            nonce = fields(first)["r"]
            sid = secrets.token_urlsafe(18)
            challenge = f"r={nonce}-server,s={b64(self.salt)},i=4096"
            self.exchanges[sid] = (first, challenge)
            return (
                401,
                b"",
                [
                    (
                        "WWW-Authenticate",
                        f"SCRAM-SHA-256 sid={sid}, data={b64(challenge.encode())}",
                    )
                ],
            )
        sid = params["sid"]
        first, challenge = self.exchanges.pop(sid)
        without_proof, proof = message.split(",p=")
        assert without_proof == f"c=biws,r={fields(challenge)['r']}"
        client, server = proofs(
            self.password, self.salt, 4096, first, challenge, without_proof
        )
        if proof != client or self.reject_login:
            if self.repeat_login_challenge == "final":
                return (401, b"", [("WWW-Authenticate", "SCRAM-SHA-256")] * 2)
            return (401, self.password.encode(), [])
        if self.bad_proof:
            server = b64(bytes(32))
        self.current_token = secrets.token_urlsafe(24)
        self.issued_at = time.monotonic()
        body = json.dumps(
            {
                "access_token": self.current_token,
                "token_type": "Bearer",
                "expires_in": self.ttl,
            }
        ).encode()
        return (
            200,
            body,
            [
                (
                    "Authentication-Info",
                    f"sid={sid}, data={b64(('v=' + server).encode())}",
                )
            ],
        )


@pytest.fixture
def native_mock():
    protocol = ScramServer()
    server = MockFireboltServer(tls=True, respond=protocol.respond, keep_alive=True)
    server.start()
    try:
        yield (
            protocol,
            server,
            {
                "uri": server.url,
                "firebolt.auth_type": "native_scram",
                "username": "some=name,other",
                "password": protocol.password,
                "firebolt.ssl_certificate_path": server.tls_cert,
            },
        )
    finally:
        server.stop()


@contextmanager
def connect(options):
    with dbapi.connect(
        driver=ADBC_DRIVER_PATH, db_kwargs=options, autocommit=True
    ) as connection:
        yield connection


def query(connection):
    with connection.cursor() as cursor:
        cursor.execute("SELECT 1")
        cursor.fetchall()


def test_login_and_one_401_replay(native_mock):
    protocol, server, options = native_mock
    options["uri"] = (
        server.url.replace("https://", "firebolt://") + "/example?ssl_mode=verify-full"
    )
    with connect(options) as connection:
        query(connection)
        assert protocol.logins == 1
        assert "database=example" in server.last_request.path
        old_token = protocol.current_token
        protocol.current_token = None
        protocol.query_challenge = 'Basic realm="alternate", bEaReR realm="example"'
        query(connection)
        assert protocol.logins == 2
        assert protocol.query_tokens == [f"Bearer {old_token}"] * 2 + [
            f"Bearer {protocol.current_token}"
        ]

        protocol.reject_query = True
        with pytest.raises(adbc.Error):
            query(connection)
        assert protocol.logins == 3
        assert len(protocol.query_tokens) == 5


@pytest.mark.parametrize(
    "challenge",
    ['Basic realm="remote, Bearer realm=example", Bearer =x', "BearerOther", None],
)
def test_401_without_bearer_challenge_is_not_replayed(native_mock, challenge):
    protocol, _, options = native_mock
    with connect(options) as connection:
        protocol.reject_query = True
        protocol.query_challenge = challenge
        with pytest.raises(adbc.Error, match="HTTP 401: token rejected"):
            query(connection)
        assert protocol.logins == 1
        assert len(protocol.query_tokens) == 1
        protocol.reject_query = False
        query(connection)
        assert protocol.logins == 1


def test_concurrent_connections_share_proactive_refresh(native_mock):
    protocol, _, options = native_mock
    protocol.ttl = 10
    with adbc.AdbcDatabase(driver=ADBC_DRIVER_PATH, **options) as database:
        assert protocol.logins == 1
        old_expiry = protocol.issued_at + protocol.ttl
        protocol.ttl = 30
        barrier = threading.Barrier(5)

        def run_query():
            with (
                adbc.AdbcConnection(database) as connection,
                adbc.AdbcStatement(connection) as statement,
            ):
                barrier.wait(timeout=15)
                statement.set_sql_query("SELECT 1")
                statement.execute_update()

        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            pending = [pool.submit(run_query) for _ in range(4)]
            # Wait until inside the driver's refresh margin, then release the workers.
            time.sleep(max(0, old_expiry - 0.8 - time.monotonic()))
            barrier.wait(timeout=5)
            for future in pending:
                future.result()
        assert protocol.logins == 2
        assert protocol.issued_at < old_expiry
        assert protocol.query_tokens == [f"Bearer {protocol.current_token}"] * 4


def test_failed_relogin_is_reported_without_replay(native_mock):
    protocol, _, options = native_mock
    with connect(options) as connection:
        protocol.current_token = None
        protocol.reject_login = True
        with pytest.raises(adbc.Error, match="SCRAM credentials rejected") as error:
            query(connection)
        assert protocol.password not in str(error.value)
        assert protocol.logins == 2
        assert len(protocol.query_tokens) == 1


@pytest.mark.parametrize(
    ("round_name", "message"),
    [
        ("first", "did not offer SCRAM"),
        ("oversized", "did not offer SCRAM"),
        ("final", "SCRAM credentials rejected"),
    ],
)
def test_unusable_login_challenges_preserve_auth_error(
    native_mock, round_name, message
):
    protocol, _, options = native_mock
    protocol.repeat_login_challenge = round_name
    protocol.reject_login = True
    with pytest.raises(adbc.Error, match=message) as error, connect(options):
        pytest.fail("unexpected successful login")
    assert error.value.status_code == adbc.AdbcStatusCode.UNAUTHENTICATED


def test_untrusted_ca_prevents_sending_login_request(native_mock, tls_mock_server):
    protocol, server, options = native_mock
    options["firebolt.ssl_certificate_path"] = tls_mock_server.tls_cert
    with (
        pytest.raises(adbc.Error, match="SCRAM login transport failed"),
        connect(options),
    ):
        pytest.fail("unexpected successful login")
    assert not server.captured
    assert protocol.logins == 0


def test_interrupted_query_is_not_replayed_and_invalidates_token(native_mock):
    protocol, _, options = native_mock
    with connect(options) as connection, connection.cursor() as cursor:
        protocol.close_query = True
        with pytest.raises(adbc.Error):
            cursor.execute("SELECT 1 /*" + "x" * (8 * 1024 * 1024) + "*/")
        assert protocol.logins == 1
        assert not protocol.query_tokens
        query(connection)
        assert protocol.logins == 2


@pytest.mark.parametrize(
    "failure", ["bad_proof", "no_offer", "wrong_password", "plaintext", "redirect"]
)
def test_login_failures_do_not_emit_secrets(native_mock, failure):
    protocol, server, options = native_mock
    if failure == "plaintext":
        options["uri"] = server.url.replace("https:", "http:")
    elif failure == "wrong_password":
        options["password"] = secrets.token_urlsafe(20)
    else:
        setattr(protocol, failure, True)
    with (
        pytest.raises(adbc.Error, match="native_scram|SCRAM") as error,
        connect(options),
    ):
        pytest.fail("unexpected successful login")
    assert protocol.password not in str(error.value)
    assert options["password"] not in str(error.value)
    if protocol.current_token:
        assert protocol.current_token not in str(error.value)
    assert not protocol.query_tokens
    assert protocol.logins == (0 if failure == "plaintext" else 1)
    assert all(request.path == "/auth/session" for request in server.captured)


def test_interrupted_upload_is_not_replayed_and_invalidates_token(native_mock):
    protocol, _, options = native_mock
    with connect(options) as connection, connection.cursor() as cursor:
        protocol.close_upload = True
        with pytest.raises(adbc.Error):
            cursor.adbc_ingest(
                "test", pa.table({"text": ["x" * (8 * 1024 * 1024)]}), mode="append"
            )
        assert protocol.logins == 1
        assert protocol.interrupted_uploads == 1
        assert not protocol.uploads
        query(connection)
        assert protocol.logins == 2


def test_401_upload_replays_the_complete_payload(native_mock):
    protocol, _, options = native_mock
    with connect(options) as connection, connection.cursor() as cursor:
        protocol.reject_upload = True
        cursor.adbc_ingest(
            "test", pa.table({"text": ["a distinct Arrow payload"]}), mode="append"
        )
        assert protocol.logins == 2
        assert len(protocol.uploads) == 1
        assert b"a distinct Arrow payload" in protocol.uploads[0]


def test_interrupted_successful_upload_response_keeps_token(native_mock):
    protocol, _, options = native_mock
    with connect(options) as connection, connection.cursor() as cursor:
        protocol.interrupt_upload_response = True
        with pytest.raises(adbc.Error):
            cursor.adbc_ingest(
                "test", pa.table({"text": ["accepted payload"]}), mode="append"
            )
        assert len(protocol.uploads) == 1
        query(connection)
        assert protocol.logins == 1
