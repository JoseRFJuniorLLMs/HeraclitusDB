"""Contra um servidor de verdade. Só corre com HERACLITUS_TEST_ADDR definido.

HERACLITUS_TEST_ADDR=127.0.0.1:7474 pytest sdk/python/tests/test_servidor_real.py
"""

import json
import os
import uuid
from pathlib import Path

import pytest

import heraclitusdb

ADDR = os.environ.get("HERACLITUS_TEST_ADDR")
pytestmark = pytest.mark.skipif(not ADDR, reason="sem HERACLITUS_TEST_ADDR")


@pytest.fixture
def db():
    ca = os.environ.get("HERACLITUS_TEST_CA")
    with heraclitusdb.connect(ADDR, root_certificates=Path(ca).read_bytes() if ca else None) as c:
        yield c


def test_documento_com_versoes_condicao_lote_e_provas(db):
    doc = f"of-{uuid.uuid4().hex[:8]}"
    a = {"doc_id": doc}
    antes = json.loads(db.signed_state())
    r = db.append(
        "Oficio",
        "primeira",
        attrs=a,
        valid_from="2026-03-01",
        expect=(doc, heraclitusdb.NEW),
        receipt=True,
    )
    assert json.loads(r["receipt"])
    with pytest.raises(heraclitusdb.HeraclitusError) as e:
        db.append("Oficio", "outra primeira", attrs=a, expect=(doc, heraclitusdb.NEW))
    assert e.value.condition_failed and not e.value.retryable

    lote = db.append_many(
        [
            {
                "kind": "Oficio",
                "content": "segunda",
                "attrs": a,
                "valid_from": "2026-03-10",
                "expect": (doc, r["lsn"]),
            },
            {"kind": "Despacho", "content": "aprovado"},
        ],
        atomic=True,
        receipt=True,
    )
    lsns = [x["lsn"] for x in lote["results"]]
    assert lsns == [lsns[0], lsns[0] + 1] and lote["receipt"]

    # Uma condição falhada num lote: nada entra.
    head = db.head()
    with pytest.raises(heraclitusdb.HeraclitusError):
        db.append_many(
            [
                {"kind": "Despacho", "content": "não entra"},
                {"kind": "Oficio", "content": "x", "attrs": a, "expect": (doc, r["lsn"])},
            ],
            atomic=True,
        )
    assert db.head() == head

    h = db.history(doc, proof=True)
    assert "segunda" in json.dumps(h, ensure_ascii=False)
    assert "segunda" not in json.dumps(db.history(doc, as_of=r["lsn"]), ensure_ascii=False)
    assert "primeira" in json.dumps(db.history(doc, valid_at="2026-03-05"), ensure_ascii=False)
    assert json.loads(db.prove([r["lsn"], lsns[0]]))
    assert json.loads(db.signed_state(antes.get("size", 0)))
