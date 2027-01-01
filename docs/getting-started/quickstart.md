# Primeiros passos, a partir do código

Para usar o HeraclitusDB, o caminho curto é o [instalador](../../README.md#instalar) e os
[primeiros cinco minutos](../../README.md#primeiros-cinco-minutos) do README. Esta página é para
quem clonou o repositório e quer ver o banco funcionando sem instalar nada. Não precisa de agente
de IA, de chave de API nem de internet depois de compilar.

## 1. Iniciar

```bash
git clone https://github.com/JoseRFJuniorLLMs/HeraclitusDB
cd HeraclitusDB
cargo build --release -p heraclitus-server -p heraclitus-cli -p heraclitus-proof
./target/release/heraclitus-server config.toml.example
```

Atende só a própria máquina, sem credenciais, e guarda tudo em `./data`. O gRPC fica na porta 7474
e o HTTP na 7475. Uma instalação de verdade tem credenciais e cifra: é o que o instalador faz.

## 2. Carregar dados e ver o que ele faz

```bash
pip install ./sdk/python
python examples/data-platform/tour.py
```

O [passeio](../../examples/data-platform/) grava órgãos, fornecedores, contratos, pagamentos e uma
sanção, todos fictícios, e mostra: dois fornecedores com o mesmo dono, o que se sabia antes de a
sanção chegar, e de onde veio cada pagamento.

## 3. Consultar

```python
import heraclitusdb

db = heraclitusdb.connect("127.0.0.1:7474")
db.query('MATCH (n:Contract) WHERE n.org = "ORG-1" RETURN n LIMIT 20')
db.query("MATCH (n) RETURN n LIMIT 20", as_of="2026-12-31")   # o que se sabia no fim desse dia
```

Nada do passado foi reescrito para que isto funcione: `AS OF` lê o histórico até aquele ponto.

## 4. Provar

```python
open("prova.json", "w").write(db.prove([0, 1]))
```

```bash
./target/release/heraclitus-verify prova.json --key @data/signing/state.pub
```

O conferidor não fala com o servidor e não abre a base. Troque uma letra de `prova.json` e confira de
novo.

Com o servidor parado, `heraclitus verify ./data` relê tudo e confere cada registro.

## 5. Ligar módulos

Busca por texto e vetores, grafo, segurança e agentes estão na edição completa e vêm desligados:

```bash
cargo build --release -p heraclitus-server --features full
HERACLITUS_MODULES=search,graph ./target/release/heraclitus-server config.toml.example
```

## A seguir

- [README](../../README.md): gravar, consultar, provar, operar
- [Agentes de IA](../agent/quickstart.md): o módulo `agent`
- [Procedimentos de operação](../runbooks/README.md)
