# SPDX-License-Identifier: Apache-2.0
import datetime
from types import SimpleNamespace

import pytest

from heraclitusdb import NEW, Client, HeraclitusError, pseudonym
from heraclitusdb import client as client_module


class FakeChannel:
    def __init__(self):
        self.closed = False

    def close(self):
        self.closed = True


class FakeStub:
    def __init__(self):
        self.append_calls = []
        self.query_calls = []
        self.admin_error = None

    def Append(self, request, *, metadata, timeout):
        self.append_calls.append((request, metadata, timeout))
        return SimpleNamespace(lsn=41, deduplicated=True, event_id="01TEST", receipt="")

    def Query(self, request, *, metadata, timeout):
        self.query_calls.append((request, metadata, timeout))
        return SimpleNamespace(json='[{"ok": true}]')

    def Admin(self, request, *, metadata, timeout):
        if self.admin_error:
            raise self.admin_error
        return SimpleNamespace(ok=True, message="ok")


class DeniedRpcError(client_module.grpc.RpcError):
    def details(self):
        return "principal sem papel Auditor"


@pytest.fixture
def fake_transport(monkeypatch):
    channel = FakeChannel()
    stub = FakeStub()
    monkeypatch.setattr(client_module.grpc, "insecure_channel", lambda *args, **kwargs: channel)
    monkeypatch.setattr(client_module.rpc, "HeraclitusStub", lambda _: stub)
    return channel, stub


def test_append_forwards_idempotency_auth_and_deadline(fake_transport):
    _, stub = fake_transport
    client = Client(token="writer-secret", timeout=12)

    result = client.append(
        "Observation",
        "conteúdo",
        agent_id="forge:client-1",
        attrs={"source": "syslog"},
        idempotency_key="source-17",
        return_metadata=True,
    )

    assert result == {"lsn": 41, "deduplicated": True, "event_id": "01TEST"}
    request, metadata, timeout = stub.append_calls[0]
    assert request.content == "conteúdo".encode()
    assert request.idempotency_key == "source-17"
    assert request.attrs == {"source": "syslog"}
    assert metadata == [("authorization", "Bearer writer-secret")]
    assert timeout == 12


def test_query_injects_as_of_without_changing_existing_clause(fake_transport):
    _, stub = fake_transport
    client = Client()

    assert client.query("MATCH (n) RETURN n", as_of=99) == [{"ok": True}]
    assert stub.query_calls[0][0].gql == "MATCH (n)  AS OF LSN 99 RETURN n"

    client.query("MATCH (n) AS OF LSN 7 RETURN n", as_of=99)
    assert stub.query_calls[1][0].gql == "MATCH (n) AS OF LSN 7 RETURN n"


def test_mtls_requires_key_and_certificate_together(monkeypatch):
    monkeypatch.setattr(client_module.rpc, "HeraclitusStub", lambda _: FakeStub())

    with pytest.raises(ValueError, match="fornecidos juntos"):
        Client(tls=True, private_key=b"key")


def test_close_closes_underlying_channel(fake_transport):
    channel, _ = fake_transport
    client = Client()
    client.close()
    assert channel.closed


def test_token_file_is_used_when_environment_token_is_absent(fake_transport, monkeypatch, tmp_path):
    _, stub = fake_transport
    token_file = tmp_path / "writer.token"
    token_file.write_text("segredo-forge-writer", encoding="ascii")
    monkeypatch.delenv("HERACLITUS_TOKEN", raising=False)
    monkeypatch.setenv("HERACLITUS_TOKEN_FILE", str(token_file))

    client = Client()
    client.append("Observation", "evento")
    assert stub.append_calls[0][1] == [("authorization", "Bearer segredo-forge-writer")]


def test_admin_wraps_grpc_failures_in_sdk_error(fake_transport):
    _, stub = fake_transport
    stub.admin_error = DeniedRpcError()
    client = Client()

    with pytest.raises(HeraclitusError, match="principal sem papel Auditor"):
        client.verify()


def test_dates_conditions_and_receipt_reach_the_request(fake_transport):
    _, stub = fake_transport
    stub.Append = lambda r, **kw: (
        stub.append_calls.append((r, None, None))
        or SimpleNamespace(lsn=9, deduplicated=False, event_id="01A", receipt="{}")
    )
    db = Client()
    r = db.append(
        "Oficio",
        "x",
        valid_from=datetime.date(2026, 3, 10),
        valid_to="2026-04-01",
        expect=("of-12", 41),
        receipt=True,
    )
    assert r == {"lsn": 9, "deduplicated": False, "event_id": "01A", "receipt": "{}"}
    pedido = stub.append_calls[0][0]
    assert (pedido.valid_from, pedido.valid_to) == ("2026-03-10", "2026-04-01")
    assert (pedido.expect.value, pedido.expect.last_lsn) == ("of-12", 41)
    assert pedido.receipt

    db.append("Oficio", "x", expect={"attr": "num", "value": "1", "last_lsn": NEW})
    pedido = stub.append_calls[1][0]
    assert pedido.expect.attr == "num"
    assert not pedido.expect.HasField("last_lsn")
    db.append("Oficio", "x")
    assert not stub.append_calls[2][0].HasField("expect")


def test_history_and_why_build_the_query(fake_transport):
    _, stub = fake_transport
    db = Client()
    db.history("of-12", attr="num", valid_at="2026-03-10", as_of=7, proof=True)
    db.why("01A", as_of=datetime.date(2026, 3, 1))
    db.query("MATCH (n) RETURN n", as_of="2026-03-01")
    assert [q[0].gql for q in stub.query_calls] == [
        'HISTORY("of-12", "num") VALID AT "2026-03-10" AS OF LSN 7 WITH PROOF',
        'WHY("01A") AS OF TIMESTAMP "2026-03-01"',
        'MATCH (n)  AS OF TIMESTAMP "2026-03-01" RETURN n',
    ]
    with pytest.raises(ValueError, match="aspas"):
        db.history('of" WITH PROOF')


def test_pseudonym_is_the_one_the_intake_makes():
    assert pseudonym("k" * 32 + "\n", "12345678901") == "t-7fa4e912e60765169c9bf9e30e66ffe6"
    assert pseudonym("j" * 32, "12345678901") != pseudonym("k" * 32, "12345678901")
    with pytest.raises(ValueError):
        pseudonym("curto", "12345678901")
