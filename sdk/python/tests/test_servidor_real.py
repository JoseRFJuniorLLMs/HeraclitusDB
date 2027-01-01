# SPDX-License-Identifier: Apache-2.0
"""Contra um servidor de verdade. Só corre com HERACLITUS_TEST_ADDR definido.

HERACLITUS_TEST_ADDR=127.0.0.1:7474 pytest sdk/python/tests/test_servidor_real.py
"""

import json
import os
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

import heraclitusdb

ADDR = os.environ.get("HERACLITUS_TEST_ADDR")
pytestmark = pytest.mark.skipif(not ADDR, reason="sem HERACLITUS_TEST_ADDR")


def ligar(**mais):
    ca = os.environ.get("HERACLITUS_TEST_CA")
    raiz = Path(ca).read_bytes() if ca else None
    return heraclitusdb.connect(ADDR, root_certificates=raiz, **mais)


@pytest.fixture
def db():
    with ligar() as c:
        yield c


def test_acima_do_limite_de_pedidos_nada_se_perde_nem_se_repete(db):
    x = uuid.uuid4().hex
    with ThreadPoolExecutor(150) as fios:
        envios = [
            fios.submit(db.append, "Nota", f"n{i}", agent_id="a", attrs={"rajada": x})
            for i in range(300)
        ]
        assert len({e.result() for e in envios}) == 300
    gravados = db.query(f'MATCH (n) WHERE n.rajada = "{x}" RETURN n LIMIT 1000')
    assert len(gravados) == len({n["content"] for n in gravados}) == 300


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


def test_ficheiros_em_partes(db, tmp_path):
    dados = b"HeraclitusDB " * ((9 << 20) // 13)
    envio = {"agent_id": "protocolo", "upload_id": uuid.uuid4().hex}
    origem = tmp_path / "laudo nº 1.pdf"

    class Interrompido:
        def __init__(self):
            self.i = 0

        def read(self, n):
            if self.i >= 5 << 20:
                raise OSError("a luz faltou")
            self.i += n
            return dados[self.i - n : self.i]

    with pytest.raises(OSError, match="luz"):
        db.put_file(Interrompido(), **envio)
    origem.write_bytes(dados)
    r = db.put_file(origem, media_type="application/pdf", attrs={"caso": "1"}, **envio)
    info, troco = db.read_file(r["lsn"], offset=(4 << 20) - 5, length=10)
    assert b"".join(troco) == dados[(4 << 20) - 5 : (4 << 20) + 5]
    assert (info["name"], info["size"]) == (origem.name, len(dados))
    db.download_file(r["lsn"], tmp_path / "copia.pdf")
    assert (tmp_path / "copia.pdf").read_bytes() == dados
    assert len(list(tmp_path.iterdir())) == 2
    with pytest.raises(heraclitusdb.HeraclitusError) as e:
        db.read_file(999_999_999)
    assert e.value.code == "NOT_FOUND"


@pytest.mark.skipif(not os.environ.get("HERACLITUS_TOKEN"), reason="sem HERACLITUS_TOKEN")
def test_outro_banco(db):
    banco = f"p{uuid.uuid4().hex[:8]}"
    assert db.admin("database-create", banco)["ok"]
    with ligar(database=banco) as c:
        r = c.append("Nota", "só aqui", agent_id="a", receipt=True)
        assert r["lsn"] == 0
