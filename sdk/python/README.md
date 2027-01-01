# heraclitusdb — SDK Python

Cliente Python amigável para o **HeraclitusDB** (banco de auditoria event-sourced: log
imutável, `AS OF`, Merkle, proveniência). Pensado para peritos e cientistas de dados
(Jupyter / Pandas).

## Instalar

```bash
pip install heraclitusdb            # (após publicação no PyPI)
# ou, a partir deste repo:
pip install ./sdk/python
```

## Uso

```python
import heraclitusdb

db = heraclitusdb.connect("127.0.0.1:7474")

# escrever no log (o rio); parents = arestas de proveniência (ULIDs)
lsn = db.append("Observation", "empresa X trocou de socio", attrs={"caso": "1"})

# consultar (GQL/Cypher subset)
rows = db.query("MATCH (n) RETURN n LIMIT 100")
df = db.query_df("MATCH (n) RETURN n LIMIT 1000")  # -> pandas.DataFrame

# viagem no tempo: estado do banco num LSN do passado
passado = db.query("MATCH (n) RETURN n", as_of=1000)

# recall semântico (ANN no manifold de produto)
db.recall("empresa de fachada que venceu licitacao", k=10)

# ofício com data de validade, gravado só se ainda não existir, com comprovante na hora
r = db.append(
    "Oficio",
    "texto da primeira versão",
    agent_id="protocolo",
    attrs={"doc_id": "of-12"},
    valid_from="2026-03-01",
    expect=("of-12", heraclitusdb.NEW),
    receipt=True,
)

# a versão nova e o despacho entram juntos, ou não entra nenhum
db.append_many(
    [
        {
            "kind": "Oficio",
            "content": "segunda versão",
            "attrs": {"doc_id": "of-12"},
            "expect": ("of-12", r["lsn"]),
        },
        {"kind": "Despacho", "content": "aprovado"},
    ],
    atomic=True,
)

db.history("of-12")  # todas as versões, e a que está em vigor
db.history("of-12", valid_at="2026-03-10")  # a que valia naquele dia
db.history("of-12", as_of="2026-03-10")  # o que se sabia naquele dia
open("prova.json", "w").write(db.prove([r["lsn"]]))  # confere com o heraclitus-verify

# arquivo grande, em partes; com o mesmo upload_id, um envio interrompido continua
f = db.put_file("laudo.pdf", agent_id="protocolo", media_type="application/pdf")
db.download_file(f["lsn"], "copia.pdf")  # confere o SHA-256

# o banco de um órgão no mesmo servidor
saude = heraclitusdb.connect("127.0.0.1:7474", token="...", database="saude")

# integridade criptográfica (Árvore de Merkle)
db.verify()  # {'ok': True, 'message': '{"merkle_ok":0,...}'}

# stream do rio
for ev in db.subscribe(from_lsn=db.head()):
    print(ev["lsn"], ev["episode"])
```

## API

| Método | O quê |
|---|---|
| `connect(addr, *, tls, root_certificates, private_key, certificate_chain, token, database)` | abre conexão (gRPC) |
| `append(kind, content, *, attrs, parents, agent_id, session_id, idempotency_key, valid_from, valid_to, expect, receipt)` | grava um registro → LSN, ou um dicionário com o comprovante |
| `append_many(events, *, atomic=False, receipt=False)` | grava vários; com `atomic`, todos ou nenhum |
| `history(doc_id, *, attr, valid_at, as_of, proof)` | todas as versões de um documento |
| `why(event_id, *, valid_at, as_of)` | a cadeia de causas |
| `prove(lsns)` | pacote de evidência para o `heraclitus-verify` |
| `signed_state(known_size=0)` | estado assinado, com a prova de continuidade |
| `query(gql, *, as_of=None)` | `as_of` é um LSN ou uma data; GQL → lista de dicts (ou texto do `EXPLAIN`) |
| `query_df(gql, *, as_of=None)` | idem → `pandas.DataFrame` |
| `recall(text, k=10)` | recall semântico |
| `subscribe(from_lsn=0)` | gerador de eventos (stream) |
| `pseudonym(segredo, valor)` | pseudónimo para pôr em `agent_id`, que fica legível no disco, no lugar de um CPF |
| `put_file(origem, *, agent_id, name, media_type, upload_id, ...)` | envia um arquivo em partes |
| `read_file(lsn, *, offset=0, length=0)` / `download_file(lsn, caminho)` | lê um arquivo, ou baixa-o conferido |
| `head()` | LSN da cabeça do log |
| `verify()` / `stats()` | Admin (Merkle / estatísticas) |

Notas: o cliente sobe o limite de mensagem gRPC para 256 MB (queries amplas como
`MATCH (n) RETURN n` podem devolver dezenas de MB).

## Licença

[Apache 2.0](LICENSE). Copyright 2026 Jose R F Junior. Pode entrar num programa seu, de código aberto ou
fechado. Vale para este cliente; o servidor do HeraclitusDB continua sob a GPL 2.0.
