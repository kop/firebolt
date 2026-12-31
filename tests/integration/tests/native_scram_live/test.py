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

"""Opt-in acceptance against a dedicated native server with five-second tokens.

Run directly with pytest, outside ``runner.py``:
``python -m pytest tests/integration/tests/native_scram_live``.
Set FIREBOLT_NATIVE_URL, FIREBOLT_NATIVE_CA, FIREBOLT_NATIVE_USER and
FIREBOLT_NATIVE_PASSWORD. For the restart test, set FIREBOLT_NATIVE_RESTART to
the path of an executable that restarts that server on the same endpoint,
preserving its data. Start without configured session signing keys. To exercise
a comma in the username, configure it on the bootstrap administrator; SQL user
creation does not allow commas.
"""

import os
import secrets
import subprocess
import time
from contextlib import contextmanager

import adbc_driver_manager as adbc
import pyarrow as pa
import pytest
import requests
from adbc_driver_manager import dbapi
from conftest import ADBC_DRIVER_PATH
from helpers.scram import b64, fields, keys, proofs, unb64

REQUIRED_ENV = (
    "FIREBOLT_NATIVE_URL",
    "FIREBOLT_NATIVE_CA",
    "FIREBOLT_NATIVE_USER",
    "FIREBOLT_NATIVE_PASSWORD",
)
AUTOCOMMIT = "adbc.connection.autocommit"
pytestmark = pytest.mark.skipif(
    not all(os.environ.get(name) for name in REQUIRED_ENV),
    reason="set " + ", ".join(REQUIRED_ENV) + " for native SCRAM acceptance",
)


@pytest.fixture
def options():
    return {
        "uri": os.environ["FIREBOLT_NATIVE_URL"],
        "firebolt.ssl_certificate_path": os.environ["FIREBOLT_NATIVE_CA"],
        "firebolt.auth_type": "native_scram",
        "username": os.environ["FIREBOLT_NATIVE_USER"],
        "password": os.environ["FIREBOLT_NATIVE_PASSWORD"],
    }


@contextmanager
def connect(options, **overrides):
    with dbapi.connect(
        driver=ADBC_DRIVER_PATH, db_kwargs={**options, **overrides}, autocommit=True
    ) as connection:
        yield connection


def execute(connection, sql):
    with connection.cursor() as cursor:
        cursor.execute(sql)


def scalar(connection, sql):
    with connection.cursor() as cursor:
        cursor.execute(sql)
        return cursor.fetchone()[0]


def control_login(options):
    def post(authorization):
        return requests.post(
            options["uri"].rstrip("/") + "/auth/session",
            data=b"",
            headers={"Authorization": authorization},
            verify=options["firebolt.ssl_certificate_path"],
            timeout=10,
            allow_redirects=False,
        )

    nonce = secrets.token_urlsafe(18)
    username = options["username"].replace("=", "=3D").replace(",", "=2C")
    first = f"n={username},r={nonce}"
    response = post("SCRAM-SHA-256 data=" + b64(("n,," + first).encode()))
    assert response.status_code == 401
    scheme, header = response.headers["WWW-Authenticate"].split(" ", 1)
    assert scheme == "SCRAM-SHA-256"
    params = fields(header)
    challenge = unb64(params["data"]).decode()
    server = fields(challenge)
    assert server["r"].startswith(nonce)
    final = f"c=biws,r={server['r']}"
    salt = unb64(server["s"])
    iterations = int(server["i"])
    client, signature = proofs(
        options["password"],
        salt,
        iterations,
        first,
        challenge,
        final,
    )
    response = post(
        f"SCRAM-SHA-256 sid={params['sid']}, data="
        + b64(f"{final},p={client}".encode())
    )
    assert response.status_code == 200
    info = fields(response.headers["Authentication-Info"])
    assert info["sid"] == params["sid"]
    assert unb64(info["data"]) == ("v=" + signature).encode()
    result = response.json()
    assert result["expires_in"] == 5
    return result["access_token"], iterations, len(salt)


def verifier(password, iterations, salt_size):
    salt = secrets.token_bytes(salt_size)
    _, stored, server = keys(password, salt, iterations)
    return f"SCRAM-SHA-256${iterations}:{b64(salt)}${b64(stored)}:{b64(server)}"


def query_with_token(options, token):
    return requests.post(
        options["uri"],
        data=b"SELECT 1",
        headers={"Authorization": f"Bearer {token}"},
        verify=options["firebolt.ssl_certificate_path"],
        timeout=10,
        allow_redirects=False,
    )


def test_users_and_login_errors(options):
    suffix = secrets.token_hex(4)
    changed = f"adbc={suffix}.unicode"
    imported = f"adbc_imported_{suffix}"
    unicode_pw = "full\u00a0width\u2168\u00ad"
    imported_pw = secrets.token_urlsafe(20)
    _, iterations, salt_size = control_login(options)
    with connect(options) as admin:
        assert scalar(admin, "SELECT session_user()") == options["username"]
        try:
            execute(admin, f"CREATE USER \"{changed}\" WITH PASSWORD '{unicode_pw}'")
            execute(
                admin,
                f"CREATE USER {imported} WITH PASSWORD '{verifier(imported_pw, iterations, salt_size)}'",
            )
            for username, password in ((changed, unicode_pw), (imported, imported_pw)):
                with connect(options, username=username, password=password) as user:
                    assert scalar(user, "SELECT session_user()") == username
            for username in (changed, f"absent_{suffix}"):
                with (
                    pytest.raises(adbc.Error, match="SCRAM credentials rejected"),
                    connect(
                        options, username=username, password=secrets.token_urlsafe(20)
                    ),
                ):
                    pytest.fail("invalid login succeeded")
            execute(admin, f"ALTER USER {imported} NOLOGIN")
            with (
                pytest.raises(adbc.Error, match="SCRAM credentials rejected"),
                connect(options, username=imported, password=imported_pw),
            ):
                pytest.fail("NOLOGIN user authenticated")
        finally:
            execute(admin, f'DROP USER IF EXISTS "{changed}"')
            execute(admin, f"DROP USER IF EXISTS {imported}")


def test_refresh_preserves_queries_metadata_and_transactions(options):
    table = f"adbc_native_{secrets.token_hex(4)}"
    expired_control, _, _ = control_login(options)
    with connect(options) as connection:
        assert scalar(connection, "SELECT 1") == 1
        assert connection.adbc_get_info()
        transaction_open = False
        try:
            with connection.cursor() as cursor:
                cursor.adbc_ingest(table, pa.table({"value": ["first"]}), mode="create")
            assert connection.adbc_get_table_schema(table).names == ["value"]
            connection.adbc_connection.set_options(**{AUTOCOMMIT: "false"})
            transaction_open = True
            execute(connection, f"INSERT INTO {table} VALUES ('in transaction')")
            time.sleep(5.2)
            assert query_with_token(options, expired_control).status_code == 401
            connection.commit()
            connection.adbc_connection.set_options(**{AUTOCOMMIT: "true"})
            transaction_open = False
            assert scalar(connection, f"SELECT count(*) FROM {table}") == 2
            assert (
                scalar(
                    connection,
                    f"SELECT count(*) FROM {table} WHERE value = 'in transaction'",
                )
                == 1
            )
            time.sleep(5.2)
            with connection.cursor() as cursor:
                cursor.adbc_ingest(
                    table, pa.table({"value": ["x" * 65536] * 128}), mode="append"
                )
            assert scalar(connection, f"SELECT count(*) FROM {table}") == 130
        finally:
            if transaction_open:
                connection.rollback()
                connection.adbc_connection.set_options(**{AUTOCOMMIT: "true"})
            execute(connection, f"DROP TABLE IF EXISTS {table}")


def test_rejected_token_after_restart(options):
    restart = os.environ.get("FIREBOLT_NATIVE_RESTART")
    if not restart:
        pytest.skip("set FIREBOLT_NATIVE_RESTART to the restart executable")
    previous, _, _ = control_login(options)
    # Start the clock before the driver's login to make the check conservative.
    started = time.monotonic()
    with connect(options) as connection:
        assert scalar(connection, "SELECT 1") == 1
        assert query_with_token(options, previous).status_code == 200
        subprocess.run([restart], check=True, timeout=60)
        assert query_with_token(options, previous).status_code == 401
        assert time.monotonic() - started < 4.5, (
            "restart must finish before proactive refresh"
        )
        assert scalar(connection, "SELECT 1") == 1


@pytest.mark.parametrize("change", ["drop", "password"])
def test_failed_refresh_after_user_changes(options, change):
    username = f"adbc_native_user_{secrets.token_hex(4)}"
    password = secrets.token_urlsafe(24)
    with connect(options) as admin:
        execute(admin, f"CREATE USER {username} WITH PASSWORD '{password}'")
        try:
            with connect(options, username=username, password=password) as user:
                assert scalar(user, "SELECT session_user()") == username
                if change == "drop":
                    execute(admin, f"DROP USER {username}")
                else:
                    execute(
                        admin,
                        f"ALTER USER {username} SET PASSWORD '{secrets.token_urlsafe(24)}'",
                    )
                    time.sleep(5.2)
                # The driver must surface the failed re-login to the caller.
                with pytest.raises(adbc.Error, match="SCRAM credentials rejected"):
                    scalar(user, "SELECT session_user()")
        finally:
            execute(admin, f"DROP USER IF EXISTS {username}")
