<p align="center">
  <img src="img/logo.jpg" alt="HeraclitusDB" width="200" />
</p>

<h1 align="center">HeraclitusDB</h1>

<p align="center"><strong>O banco de dados que guarda o que aconteceu, e prova.</strong></p>

<p align="center">
  <img src="https://img.shields.io/badge/vers%C3%A3o-6.0.1-1351B4" alt="versão 6.0.1" />
  <img src="https://img.shields.io/badge/n%C3%BAcleo-Rust-071D41" alt="Rust" />
  <img src="https://img.shields.io/badge/licen%C3%A7a-GPL--2.0--only-168821" alt="GPL-2.0-only" />
  <img src="https://img.shields.io/badge/provas-RFC%209162%20%2B%20Ed25519-0C326F" alt="RFC 9162 e Ed25519" />
  <img src="https://img.shields.io/badge/roda%20em-Linux%20%7C%20Docker-071D41" alt="Linux e Docker" />
</p>

Um banco comum guarda o valor de agora. O HeraclitusDB guarda cada registro para sempre, na
ordem em que chegou, e entrega um comprovante que qualquer pessoa confere em outra máquina,
sem acesso ao banco e sem precisar confiar em quem o opera.

Serve para aquilo que um dia alguém vai questionar: processos, contratos, decisões, prontuários,
acessos, ordens de pagamento, ações de sistemas e de agentes de IA. Entra ao lado dos sistemas
que já existem, sem substituir nenhum.

| A pergunta | Como ele responde |
|---|---|
| Este registro é o mesmo que foi gravado? | [Comprovante](#o-comprovante-na-hora) conferido fora do banco |
| Alguém mexeu no histórico depois? | [Auditor](#vigiar-de-fora) em outra máquina, que guarda o último estado assinado |
| Quem mais confirma, além de vocês? | [Testemunhas](#testemunhas-de-outra-instituição): outra instituição assina que viu este histórico |
| Foi mesmo esta pessoa que enviou? | [Assinatura de quem envia](#assinatura-de-quem-envia), feita no computador dela |
| Quais foram as versões deste documento, e qual vale? | [`HISTORY`](#o-histórico-de-um-documento) |
| O que valia no dia 10? E o que se sabia no dia 10? | [`VALID AT` e `AS OF`](#as-duas-datas) |
| O que levou a esta decisão? | [`WHY`](#por-que-aconteceu) |
| Quem consultou? Quem tentou e foi barrado? | [Auditoria](#o-que-fica-registrado) no próprio histórico |
| E o direito de ser esquecido? | [Apagar uma pessoa](#apagar-uma-pessoa-lgpd) sem quebrar nenhuma prova |
| Cada órgão vê só o que é dele? | [Um banco por órgão](#um-banco-por-órgão), isolados no mesmo servidor |
| E o que já não se deve guardar? | [Retenção](#prazo-de-guarda): o conteúdo sai no prazo, e as provas ficam |

**Sumário:** [Instalar](#instalar) · [Primeiros cinco minutos](#primeiros-cinco-minutos) ·
[Gravar](#gravar) · [Consultar](#consultar) · [Provar](#provar) ·
[Trazer dados de outros sistemas](#trazer-dados-de-outros-sistemas) ·
[Entregar a outros sistemas](#entregar-a-outros-sistemas) ·
[Segurança](#segurança) · [Operar](#operar) · [Vários servidores](#vários-servidores) ·
[Edição completa](#edição-completa) · [Como funciona](#como-funciona-por-dentro) ·
[O que ele não faz](#o-que-ele-não-faz) · [Compilar e testar](#compilar-e-testar) ·
[Documentação](#documentação)

> O HeraclitusDB é um projeto independente. Não é produto oficial, homologado, certificado ou
> endossado por nenhum órgão público. Ele dá mecanismos técnicos de prova; o valor jurídico de
> cada prova depende do caso e de quem a avalia.

---

## Instalar

O HeraclitusDB é testado e entregue para Linux, em x86-64.

### Em um comando

```bash
curl -fsSL https://github.com/JoseRFJuniorLLMs/HeraclitusDB/releases/latest/download/instalar.sh | sudo sh
```

O HeraclitusDB roda em Linux de 64 bits.

### O que a instalação faz

1. baixa o pacote e confere a soma dele;
2. cria um usuário sem privilégios para o serviço;
3. cria as credenciais, uma de administração e uma de escrita;
4. liga a cifra em disco;
5. inicia o serviço, atendendo só a própria máquina.

Rodar de novo atualiza os programas e não toca nos dados, na configuração nem nas credenciais.

| O quê | Onde |
|---|---|
| Configuração | `/etc/heraclitusdb/heraclitus.toml` |
| Credenciais | `/etc/heraclitusdb/credentials` |
| Dados | `/var/lib/heraclitusdb` |
| Serviço | `systemctl status heraclitusdb` |

As opções vão no fim do comando, depois de `sudo sh -s --`:

| Opção | Para quê |
|---|---|
| `--painel` | liga o [painel](#o-painel) |
| `--completa` | a edição com os [módulos opcionais](#edição-completa) |
| `--versao v6.0.1` | uma versão específica |
| `--arquivo pacote.tar.gz` | instala sem internet, de um pacote já baixado |
| `--pasta DIR` | instala tudo em uma pasta, sem root e sem serviço |
| `--remover` | tira os programas; os dados ficam |

### Docker

```bash
git clone https://github.com/JoseRFJuniorLLMs/HeraclitusDB
cd HeraclitusDB
docker compose -f deploy/compose.yaml up --build --detach --wait
```

Na primeira vez a imagem cria o certificado TLS e as credenciais em um volume separado dos dados.
O arquivo [deploy/compose.yaml](deploy/compose.yaml) mostra como buscá-los.

### Outros caminhos

- **Pacotes `.deb` e `.rpm`:** estão em cada [release](https://github.com/JoseRFJuniorLLMs/HeraclitusDB/releases). Instalam o serviço parado.
- **Kubernetes:** `helm install heraclitus deploy/helm/heraclitus`.
- **Pelo código:** ver [Compilar e testar](#compilar-e-testar).

Cada arquivo de uma release traz a atestação de que foi a CI deste repositório que o fez:

```bash
gh attestation verify instalar.sh --repo JoseRFJuniorLLMs/HeraclitusDB
```

Já usa a versão 3 ou a 4? A base abre sem conversão. Leia antes as [notas da versão 5](docs/md/RELEASE_NOTES_v5.0.0.md)
e, se vem da 3, o [guia de migração](docs/md/MIGRACAO_v4.md).

---

## Primeiros cinco minutos

Estes comandos usam o endereço HTTP do servidor. No Linux, com a instalação padrão:

```bash
TOKEN=$(sudo cat /etc/heraclitusdb/credentials/writer.token)
api() { curl -sS -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' "http://127.0.0.1:7475$1" ${2:+-d "$2"}; echo; }
```

**1. Grave um documento e peça o comprovante.**

```bash
api /v1/events '{
  "agent_id": "protocolo",
  "kind": "Oficio",
  "content": "Ofício 12/2026, primeira versão",
  "attrs": {"doc_id": "of-12"},
  "valid_from": "2026-03-01",
  "receipt": true
}' > resposta.json
```

**2. Grave uma versão nova.**

```bash
api /v1/events '{
  "agent_id": "protocolo",
  "kind": "Oficio",
  "content": "Ofício 12/2026, segunda versão",
  "attrs": {"doc_id": "of-12"},
  "valid_from": "2026-03-10"
}'
```

**3. Veja as duas versões, e a que valia no dia 5.**

```bash
api /v1/query '{"gql": "HISTORY(\"of-12\")"}'
api /v1/query '{"gql": "HISTORY(\"of-12\") VALID AT \"2026-03-05\""}'
```

**4. Leve a prova para outra máquina e confira lá.** O `heraclitus-verify` não usa a rede nem a base:

```bash
api /v1/prove '{"lsns": [0, 1]}' > prova.json
sudo cat /var/lib/heraclitusdb/signing/state.pub > chave.txt
heraclitus-verify prova.json --key @chave.txt
```

```text
CONFERE
Base heraclitusdb/cc6404353717f00ea18aacd9154615b8
Estado assinado em 2026-12-30T21:25:55.567Z com 2 registros

Registro 0 (01MB4DGT2A5CC0C0ZW33M9NVS5)
  gravado em   2026-12-30T21:25:55.403Z
  agente       protocolo
  tipo         Oficio
  conteúdo     Ofício 12/2026, primeira versão
  válido desde 2026-03-01T00:00:00.000Z
  doc_id       of-12
...
```

Abra `prova.json`, troque uma letra e confira de novo: ele responde `NÃO CONFERE` e sai com código 1.

---

## Gravar

Um registro é um evento: quem, que tipo, o conteúdo e os atributos.

| Campo | |
|---|---|
| `agent_id` | quem fala: a pessoa, o sistema ou o titular dos dados. Cada um tem a sua chave de cifra. Fica legível no disco: para pessoas, use um [pseudônimo](#apagar-uma-pessoa-lgpd) |
| `session_id` | o que agrupa eventos: um processo, um atendimento, uma conversa. Também fica legível |
| `kind` | o tipo, à sua escolha: `Oficio`, `Despacho`, `Acesso` |
| `content` | texto ou JSON; para bytes, `content_base64` |
| `attrs` | atributos para procurar: `{"doc_id": "of-12", "orgao": "saude"}` |
| `parents` | os eventos que levaram a este |
| `valid_from`, `valid_to` | quando o fato vale no mundo |
| `idempotency_key` | repetir o pedido com a mesma chave não grava duas vezes |
| `expect` | grava só se nada mudou |
| `receipt` | devolve o comprovante assinado |

### Da sua linguagem

Há clientes para **Python, Java, .NET, Node e Go**, sem dependências de terceiros nos quatro últimos. Todos
gravam, consultam, provam, seguem o histórico e enviam arquivos grandes, e passam no mesmo roteiro
de testes contra um servidor de verdade. O guia de cada um está em [sdk](sdk/README.md).

```python
import heraclitusdb

db = heraclitusdb.connect("127.0.0.1:7474", token=open("writer.token").read())
db.append("Oficio", "Ofício 12/2026", agent_id="protocolo", attrs={"doc_id": "of-12"})
```

```js
import { Heraclitus } from 'heraclitusdb';

const db = new Heraclitus('http://127.0.0.1:7475', { token });
await db.append({ agentId: 'protocolo', kind: 'Oficio', content: 'Ofício 12/2026', attrs: { doc_id: 'of-12' } });
```

Para experimentar sem escrever nada, `http://127.0.0.1:7475/docs` mostra toda a API HTTP e deixa fazer as
chamadas no navegador. A descrição OpenAPI está em `/openapi.json`.

### Arquivos grandes

Um arquivo vai em partes de até 8 MiB, em qualquer ordem, e um envio interrompido continua de onde
parou. No fim, o servidor confere o SHA-256 do conjunto e grava um registro só, que se prova como os outros.

```bash
heraclitus file --token-file writer.token send laudo.pdf --agent protocolo --attr doc_id=laudo-1
heraclitus file --token-file writer.token get 42 --to copia.pdf
```

### O comprovante, na hora

Com `receipt`, a resposta traz o registro, o caminho dele até a raiz do histórico e o estado
assinado pelo servidor. Só sai depois de o registro estar no disco. Guarde junto do documento:
serve sozinho, mesmo que o banco deixe de existir.

### Tudo ou nada

Vários registros que entram juntos, seguidos, ou não entra nenhum:

```python
db.append_many([
    {"kind": "Oficio", "content": "segunda versão", "agent_id": "protocolo", "attrs": {"doc_id": "of-12"}},
    {"kind": "Despacho", "content": "aprovado", "agent_id": "chefia"},
], atomic=True)
```

Uma queda de energia no meio não deixa um lote pela metade.

### Só se nada mudou

Duas pessoas editam o mesmo documento; a segunda não pode passar por cima sem saber:

```python
r = db.append("Oficio", "v1", agent_id="protocolo", attrs={"doc_id": "of-13"},
              expect=("of-13", heraclitusdb.NEW), return_metadata=True)   # só se não existir
db.append("Oficio", "v2", agent_id="protocolo", attrs={"doc_id": "of-13"},
          expect=("of-13", r["lsn"]))                                     # só se a última for a que eu li
```

Se mudou, a gravação é recusada e o erro diz qual é o último registro.

---

## Consultar

A linguagem é um subconjunto do Cypher, com as datas e as provas por cima.

```cypher
MATCH (n:Oficio) WHERE n.orgao = "saude" AND n.lsn > 100 RETURN n ORDER BY n.lsn DESC LIMIT 20
```

`n.lsn`, `n.kind`, `n.agent_id`, `n.session_id`, `n.content` e qualquer atributo podem ir no
`WHERE`, no `RETURN` e no `ORDER BY`. `EXPLAIN` antes da consulta mostra o plano.

### O histórico de um documento

```cypher
HISTORY("of-12")
HISTORY("of-12") VALID AT "2026-03-05"
HISTORY("2026-0014", "processo") AS OF TIMESTAMP "2026-03-31" WITH PROOF
```

Devolve todas as versões, em ordem: o que cada uma substituiu, por qual foi substituída e qual
está em vigor. O documento é o atributo `doc_id`, ou o que vier como segundo argumento. Com
`WITH PROOF`, a resposta traz a prova de todas as versões em um pacote só.

### As duas datas

Todo fato tem duas: quando **valeu** e quando **se soube**. Um ofício de 1º de março pode ter sido
corrigido em abril, com efeito retroativo.

```cypher
MATCH (n:Oficio) VALID AT "2026-03-10" RETURN n
MATCH (n:Oficio) AS OF TIMESTAMP "2026-03-10" RETURN n
MATCH (n:Oficio) VALID AT "2026-03-10" AS OF TIMESTAMP "2026-04-30" RETURN n
```

A primeira responde o que valia no dia 10, com tudo o que se sabe hoje. A segunda, o que o banco
sabia no fim do dia 10. A terceira cruza as duas: o que valia no dia 10, segundo o que se sabia em
30 de abril.

As datas se escrevem como datas: `2026-03`, `2026-03-10`, `2026-03-10T14:30`,
`2026-03-10T14:30:00-03:00`. Sem fuso, vale o de `default_utc_offset`, que o instalador acerta pelo
da máquina.

### Por que aconteceu

```cypher
WHY("01MB4DGT3DE7BWB36JXGZ0HDHQ")
WHY("01MB4DGT3DE7BWB36JXGZ0HDHQ") AS OF LSN 1500
PROVENANCE("01MB4DGT3DE7BWB36JXGZ0HDHQ")
```

`WHY` percorre a cadeia de causas, pelos `parents` de cada evento. `PROVENANCE` dá só as causas
diretas.

### Acompanhar ao vivo

```python
for evento in db.subscribe(from_lsn=db.head()):
    print(evento["lsn"], evento["episode"]["content"])
```

---

## Provar

```mermaid
flowchart LR
  A[Sistema] -->|grava| B[(HeraclitusDB)]
  B -->|comprovante| C[Quem gravou]
  C -->|anos depois| D[heraclitus-verify]
  B -->|estado assinado, a cada minuto| E[heraclitus-auditor<br/>em outra máquina]
  B <-->|estado, e a assinatura dela| T[heraclitus-witness<br/>em outra instituição]
  E -->|o histórico mudou| F[Aviso]
  D -->|confere, sem o banco| G[Perito, juiz, cidadão]
```

### Conferir um comprovante

```bash
heraclitus-verify comprovante.json --key @chave.txt
heraclitus-verify comprovante.json --key @chave.txt --json
```

Sai com 0 se confere, 1 se não confere e 2 se não deu para ler. Tudo o que ele mostra vem dos
bytes que a prova cobre.

A chave pública é da base, e chega a quem confere **por outro caminho que não o próprio servidor**:
um site institucional, um diário oficial, um papel. `heraclitus signing show <dados>` mostra qual é.

O formato está [escrito por inteiro](docs/md/FORMATO_DAS_PROVAS.md), com
[provas de exemplo, boas e adulteradas](crates/heraclitus-proof/vetores), para quem quiser
escrever um conferidor próprio. O nosso não compartilha código com o banco.

### Vigiar de fora

Um administrador com acesso ao disco pode apagar e refazer um histórico inteiro, e assiná-lo de
novo. Quem descobre isso é quem guardou o estado de antes:

```bash
heraclitus-auditor watch --server https://banco.exemplo:7474 --key @chave.txt \
  --token-file leitor.token --webhook https://avisos.exemplo/heraclitus
```

A cada volta ele exige a prova de que o histórico novo continua o que já tinha visto. Se algo foi
apagado ou reescrito, avisa, guarda a prova e sai com código 1. Rode em outra máquina, com outro
dono. Dois auditores comparam os seus estados com `heraclitus-auditor compare`, para apanhar um
servidor que mostre um histórico diferente a cada um.

### Testemunhas de outra instituição

Uma testemunha confere que o histórico só cresceu e assina o que viu. A prova passa a trazer essa
assinatura, e vale mesmo para quem não confia em quem opera o banco. A testemunha **não vê os dados**: só
quantos registros há, um resumo e a data.

```bash
heraclitus-witness serve --dir testemunha                                 # na outra instituição
heraclitus-witness collect --server http://127.0.0.1:7474 --key @chave.txt \
  --token-file auditor.token --witnesses testemunhas.txt --need 2         # aqui
heraclitus-verify prova.json --key @chave.txt --witness @testemunhas.txt --need 2
```

Os passos completos estão em [Testemunhas](docs/md/TESTEMUNHAS.md).

### Assinatura de quem envia

Por padrão, quem gravou fica escrito, mas é o servidor que o diz. Com `[authors]` na configuração,
cada pessoa ou sistema assina o que envia com uma chave que só ele tem, e o servidor confere antes de
gravar. O `heraclitus-verify` mostra quem assinou e recusa uma assinatura que não confira.

```bash
heraclitus-author send --key maria.chave --database-key @chave.txt --server http://127.0.0.1:7474 \
  --token-file writer.token evento.json
```

Troca, perda e roubo de chave, e de quem era cada chave em cada data, estão em
[Assinatura de quem enviou](docs/md/ASSINATURA_DE_AUTORIA.md). Não é uma assinatura ICP-Brasil.

### Trocar a chave

```bash
heraclitus signing rotate /var/lib/heraclitusdb      # com o servidor parado
```

A troca vai assinada pelas duas chaves, e quem confiava na antiga segue sozinho para a nova.

A chave do servidor também pode nascer e ficar em um [HSM](docs/md/HSM.md), de onde não sai.

### Carimbo do tempo

A hora de um registro é a do relógio do servidor. Para uma data atestada por terceiros, o servidor
pede carimbos RFC 3161 a uma autoridade, como as da ICP-Brasil, e guarda os recibos. As âncoras de
confiança são instaladas por quem opera; nenhuma vem pronta. As chaves estão em `compliance_*`, em
[config.toml.example](config.toml.example).

---

## Trazer dados de outros sistemas

### Por HTTP, com fila

O `heraclitus-carontes` (o Carontes, antes `heraclitus-intake` — o nome antigo continua
funcionando como alias) recebe os eventos, guarda em uma fila no disco e responde na hora. Se o banco
estiver parado, eles esperam; quando voltar, entram em ordem e uma vez só.

```bash
heraclitus-carontes http --server http://127.0.0.1:7474 --token-file writer.token --queue /var/lib/heraclitus-fila
```

O sistema de origem manda o mesmo JSON de `/v1/events` para `http://127.0.0.1:7480/v1/events`. O
que o banco recusar fica em `rejeitados.jsonl`, com o motivo.

### Do PostgreSQL

Cada `INSERT`, `UPDATE` e `DELETE` das tabelas escolhidas vira um evento, sem mudar o sistema que
as usa:

```bash
heraclitus-carontes postgres-sql public.contratos:id public.pagamentos:id > captura.sql
psql -f captura.sql
heraclitus-carontes postgres --server http://127.0.0.1:7474 --token-file writer.token \
  --dsn-file ligacao.txt --attr orgao=cod_orgao
```

A alteração e o aviso dela entram na mesma transação do PostgreSQL: ou os dois, ou nenhum. As
alterações de uma transação entram juntas no HeraclitusDB; as de mais de mil linhas entram por
partes, em ordem. As versões de cada linha entram na ordem em que aconteceram.

Se já tinha instalado a captura com uma versão de teste da 4, rode de novo o SQL de
`postgres-sql`: ele cria um índice novo na tabela de saída e não apaga nada.

### HTTP e gRPC diretos

| HTTP | gRPC | |
|---|---|---|
| `POST /v1/events` | `Append`, `AppendBatch` | gravar um ou vários |
| `POST /v1/query` | `Query` | consultar |
| `POST /v1/prove` | `Prove` | o pacote de provas de vários registros |
| `GET /v1/state` | `SignedState` | o estado assinado |
| `GET /v1/events?from_lsn=0` | `Subscribe` | acompanhar ao vivo |
| `/v1/files/...` | `PutPart`, `CompleteFile`, `ReadFile` | arquivos em partes |
| `POST /v1/admin` | `Admin` | bancos, usuários e retenção |

O banco vai no cabeçalho `X-Heraclitus-Database`. Todas as operações, com exemplos, estão na página
`/docs` do próprio servidor. O contrato gRPC está em
[heraclitus.proto](crates/heraclitus-proto/proto/heraclitus.proto).

---

## Entregar a outros sistemas

O `heraclitus-delivery` leva cada registro novo para um endereço HTTP seu ou para uma tabela no
PostgreSQL, na ordem. Só avança depois que o outro lado confirma. Se algo cair, retoma onde parou, sem
pular nenhum.

```bash
heraclitus-delivery webhook --server http://127.0.0.1:7474 --token-file leitor.token \
  --to https://sistema.exemplo/heraclitus --secret-file segredo.txt --state /var/lib/entrega
heraclitus-delivery postgres --server http://127.0.0.1:7474 --token-file leitor.token \
  --dsn-file ligacao.txt
```

No PostgreSQL cada registro entra uma vez só. Por HTTP, um registro pode ser repetido se a resposta se
perder, e o número dele permite descartar a repetição. Filtros, recusas e provas junto com cada
registro estão em [Entrega](docs/md/ENTREGA.md).

---

## Segurança

### Quem pode o quê

Cada sistema e cada pessoa tem a sua credencial. Criar, bloquear e trocar o token vale no pedido
seguinte, sem reiniciar:

```bash
heraclitus user --token-file admin.token create ana --role writer --in saude --token-to ana.token
heraclitus user --token-file admin.token block ana
```

O token aparece uma única vez, para quem o criou; o banco guarda o resumo dele. Quem criou e quem
bloqueou fica no histórico. As credenciais do arquivo `credentials.json` continuam valendo ao lado
dessas, e o servidor relê o arquivo sozinho.

| Papel | Pode |
|---|---|
| `reader` | consultar e pedir provas |
| `writer` | o mesmo, e gravar |
| `auditor` | consultar tudo, inclusive o rastro da auditoria e as métricas |
| `admin` | tudo |

Uma credencial pode ficar presa a um órgão, a um processo ou a qualquer atributo:

```json
{
  "principal": "sistema-da-saude",
  "token_blake3": "<resumo do token>",
  "roles": ["writer"],
  "scopes": [{"orgao": "saude"}]
}
```

Ela só vê e só grava o que tem `orgao = saude`. Um registro de fora é, para ela, como se não
existisse: a recusa não conta que ele existe.

O arquivo guarda o resumo BLAKE3 do token, e nunca o token. Para criar um:

```bash
openssl rand -hex 32 | tr -d '\n' > saude.token
heraclitus-server --credential-hash-stdin < saude.token
```

### Um banco por órgão

Um servidor atende vários bancos, cada um com a sua pasta, o seu histórico, a sua chave de assinatura
e as suas chaves de cifra. Uma consulta em um banco não tem como chegar aos arquivos de outro.

```bash
heraclitus database --token-file admin.token create saude
heraclitus database --token-file admin.token suspend saude      # tira do ar; os dados ficam
```

Quem cria bancos é uma credencial `admin` com `"databases": ["*"]`, como a que o instalador faz. Se a sua
instalação vem da versão 4, acrescente essa linha à dela em `credentials.json`; não é preciso reiniciar.

Uma credencial diz em que bancos entra. Pedir um banco em que ela não entra dá a mesma resposta,
exista ele ou não. A base que já existia é o banco `principal`, e quem só tem um banco não muda nada.

### Prazo de guarda

Uma regra diz que tipo de registro perde o conteúdo depois de quantos dias:

```bash
heraclitus retention --token-file admin.token set acessos --days 1825 --kind Acesso
heraclitus retention --token-file admin.token preview           # o que sairia agora
```

O conteúdo sai do disco. Ficam o número de ordem, a hora e o resumo do registro, e por isso todas as
provas continuam conferindo, inclusive as que já foram entregues. O que está sob suspensão legal não
sai. Sem regras, nada sai. As decisões estão em [bancos e retenção](docs/md/BANCOS-E-RETENCAO.md).

### O que fica registrado

Pedidos recusados entram no próprio histórico: quem tentou, o quê e quando. As operações de
administração também. Com `audit_queries = true`, cada consulta deixa registro, e uma consulta que
não possa ser registrada não é respondida.

### Na rede

Fora de `127.0.0.1` o gRPC só atende com TLS e credenciais; sem eles, o servidor nem inicia. Com
`tls_client_ca_path`, cada cliente também apresenta um certificado. O HTTP não tem TLS próprio:
fica em `127.0.0.1`, com um proxy na frente quando precisar sair.

`[client_limits]` limita conexões, pedidos simultâneos e pedidos por segundo de cada cliente, para
um sistema com defeito não derrubar os outros. Sem configurar nada são 256 conexões por endereço e 500
pedidos por segundo por credencial. Quem passa pouco do ritmo espera a vez; quem passa muito recebe
`429` (`RESOURCE_EXHAUSTED` no gRPC) e quanto esperar, e o pedido não chega a ser executado. Os
clientes de Java, .NET, Node, Go, Python e Rust esperam e repetem sozinhos. Para gravar mais do que
isso, envie em lotes: um lote conta como um pedido.

### No disco

Com `encryption_at_rest`, que o instalador liga, conteúdo e atributos ficam cifrados com
ChaCha20-Poly1305 e uma chave por `agent_id`. Ficam legíveis a ordem, a hora,
o `kind`, o `session_id` e o próprio `agent_id`: não ponha neles nada que identifique uma pessoa.

### Dados que nem o servidor lê

A cifra em disco protege contra quem leva a máquina, mas o servidor lê o conteúdo. Quando nem ele deve
ver, o `heraclitus-private` cifra antes de enviar, e ainda deixa procurar depois:

```bash
heraclitus-private new-key --key privado.chave
heraclitus-private append --server http://127.0.0.1:7474 --token-file writer.token --key privado.chave \
  --agent t-8f2c --kind Pagamento --content "Pagamento da obra da escola" --attr cpf=123.456.789-01 --index cpf
heraclitus-private search --server http://127.0.0.1:7474 --token-file writer.token --key privado.chave \
  --field cpf=12345678901
```

O servidor não vê o conteúdo nem o que se procura, mas vê quais registros têm o mesmo valor. Leia
[o que ele ainda vê](docs/md/DADOS_PRIVADOS.md#o-que-o-servidor-ainda-vê) antes de escolher os campos. Quem
perde a chave perde os dados.

### Apagar uma pessoa (LGPD)

O que se apaga é o que está sob um `agent_id`, a etiqueta da chave de cada titular. Ela **não** é
cifrada e continua no disco depois do apagamento. Nunca ponha ali um CPF ou um nome: use um pseudônimo.

```python
segredo = open("pseudonimos.segredo").read()              # 32 ou mais caracteres; guarde com as chaves
titular = heraclitusdb.pseudonym(segredo, "123.456.789-01")
db.append("Cadastro", "dados da pessoa", agent_id=titular)
```

E para apagar, com a credencial de administração:

```python
db.shred(heraclitusdb.pseudonym(segredo, "123.456.789-01"))
```

Quem grava não espera pelo apagamento, mas quem o pede sim: cerca de meio minuto com um milhão de
registros. Destrói a chave daquele titular. O conteúdo dele deixa de ser legível para sempre, o histórico não é
reescrito, e todas as provas continuam conferindo. Uma cópia de segurança restaurada não traz a
pessoa de volta, e o servidor avisa se alguém repuser uma chave antiga. O apagamento fica registrado
e tem a sua própria prova.

Só funciona com a cifra ligada desde a gravação. O `heraclitus-carontes` faz os mesmos pseudônimos com
`--pseudonym-key-file`.

---

## Operar

### O painel

Com `panel = true`, em `http://127.0.0.1:7475/painel`: a situação da base, o histórico de um
documento por data, as provas para baixar e uma caixa de consulta. Só lê, e pede a credencial. Vem
desligado.

### Cópias de segurança

Com o banco ligado e gravando:

```bash
heraclitus backup create /var/lib/heraclitusdb --to /copias/dados --incremental
heraclitus backup keys   /var/lib/heraclitusdb --to /cofre/chaves
heraclitus backup verify /copias/dados/<cópia>
heraclitus backup restore /copias/dados/<cópia> --to /nova/pasta \
  --keys /cofre/chaves/<chaves> --erasures-from /cofre/chaves/<chaves>
```

No lugar de `<cópia>` e `<chaves>` vai o nome que cada comando mostrou, com a data e a hora. Os dados e
as chaves vão para lugares diferentes, e o programa recusa colocá-los juntos. Em `--erasures-from` vai
sempre a cópia de chaves mais recente: é ela que mantém apagado quem foi apagado depois. Cada cópia
incremental é completa: o que não mudou só não ocupa disco de novo.

Os passos, os prazos e o ensaio de recuperação estão em [backup](docs/runbooks/backup.md) e
[restore](docs/runbooks/restore.md).

### O disco

Um vigia interno relê a base inteira aos poucos, por padrão uma vez por dia, e confere cada registro
com a árvore do histórico. Se o disco devolver um byte diferente, ele avisa no log, nas métricas e no
painel, e diz em que registro começa.

Se houver outra cópia do histórico, o segmento estragado é refeito, e só entra se der exatamente o mesmo
resumo. Em um cluster isso acontece sozinho, com os registros dos outros servidores. Com um servidor só, a
partir de uma cópia de segurança:

```bash
heraclitus repair /var/lib/heraclitusdb --from /copias/dados/<cópia>     # com o servidor parado
```

O que ele faz e o que não faz está em [Reparo do disco](docs/md/REPARO.md).

Uma gravação só é confirmada depois de estar no disco. Depois de uma queda de energia, o servidor
separa o que ficou pela metade e nunca foi confirmado, e inicia. Se faltar algo que **foi**
confirmado, ele não inicia sozinho: `heraclitus recover-tail` mostra o que se perderia.

### Acompanhar

| | |
|---|---|
| `GET /healthz` | está no ar; sem credencial |
| `GET /metrics` | métricas para o Prometheus |
| `GET /stats` | resumo em JSON |
| `GET /docs` | a API HTTP, com exemplos para experimentar |
| `heraclitus top` | tela ao vivo no terminal |
| `heraclitus verify <dados>` | relê tudo e confere; sai com 1 se algo não confere e com 3 se tudo se lê mas alguém mexeu na pasta |
| `heraclitus storage doctor <dados>` | diagnóstico dos arquivos |

Em [deploy/monitoramento](deploy/monitoramento) há um painel pronto para o Grafana e os alertas para o
Prometheus. O que não pode faltar é o de `heraclitus_scrub_failures` acima de zero. Com
`log_format = "json"`, o log do servidor sai em JSON, uma linha por acontecimento. O guia é
[monitoramento](docs/md/MONITORAMENTO.md).

### Configurar

[config.toml.example](config.toml.example) traz todas as chaves, com o valor padrão, o que fazem e a
variável de ambiente de cada uma. Um nome errado impede o início, em vez de passar em silêncio.

---

## Vários servidores

Três ou mais servidores com o mesmo histórico, por consenso Raft, na edição completa. Uma gravação só
é confirmada quando a maioria a tem no disco. Se um cai, os outros continuam; quando volta, ele se
atualiza sozinho. Se o disco de um estraga um segmento, ele o refaz com os registros dos outros.

```toml
[replication]
node_id = 1
raft_addr = "10.0.0.1:8474"
peers = { 1 = "10.0.0.1:8474", 2 = "10.0.0.2:8474", 3 = "10.0.0.3:8474" }
bootstrap = true                 # só no primeiro
transport = "grpc"
tls_cert_path = "/etc/heraclitusdb/raft/no.crt"
tls_key_path = "/etc/heraclitusdb/raft/no.key"
tls_ca_path = "/etc/heraclitusdb/raft/ca.crt"
```

Comprovantes, lotes, condições, bancos, usuários, retenção e arquivos grandes funcionam como em um
servidor só. Cada banco tem o seu próprio consenso: um banco parado não prende os outros. Cada nó assina com a sua própria
chave. A cifra em disco e a replicação ainda não funcionam juntas, e o servidor recusa a combinação.

---

## Edição completa

O núcleo faz tudo o que está acima, menos a replicação. A edição completa traz também o código dos
módulos, desligados até a configuração pedir:

```toml
modules = ["search", "graph"]
```

| Módulo | O que acrescenta |
|---|---|
| `search` | busca por texto (BM25) e por vetores, sozinhas ou combinadas: `RECALL`, `NEAREST`, `FUSE` |
| `graph` | relações entre entidades ao longo do tempo: `NEIGHBORS`, `TRAVERSE`, `RESOLVE`, `COMMUNITY` |
| `soc` | eventos de segurança, regras Sigma, correlação, casos e o Sentinel |
| `agent` | registro do que agentes de IA fizeram, e o [gateway](docs/agent/quickstart.md) que permite, barra ou pede aprovação |

Outros recursos pesados se compilam à parte: `analytics` (SQL com DataFusion e Arrow Flight), `tier`
(armazenamento de objetos, Parquet, Iceberg e Delta), `distill` e `gpu`.

Um módulo pode ser ligado depois: os índices dele são construídos a partir do histórico.

---

## Como funciona por dentro

```mermaid
flowchart TB
  C[HTTP, gRPC, clientes] --> S[Servidor<br/>credenciais, papéis, alcance, limites]
  S --> L[(Log HRKL v6<br/>só acrescenta)]
  L --> T[Árvore do histórico<br/>RFC 9162]
  T --> E[Estado assinado<br/>Ed25519]
  L --> I[Índices e vistas<br/>refazem-se do log]
  I --> Q[Consultas]
  V[Vigia] -.relê.-> L
  V -.confere.-> T
```

- **O log é a verdade.** Cada registro entra no fim, com um número de ordem (LSN) e a hora. Nada é
  alterado. Os segmentos cheios são fechados e comprimidos; a identidade de cada registro vem do
  conteúdo dele, e não do arquivo em que está.
- **A árvore prova.** O resumo de cada registro é uma folha de uma árvore de Merkle, a mesma dos
  registros públicos de certificados da internet. Uma prova de um registro entre um milhão tem 20
  resumos.
- **O resto se refaz.** Índices, vistas e a própria árvore são construídos a partir do log. Perdê-los
  custa tempo, e não dados.

### As partes do código

| Crate | |
|---|---|
| `heraclitus-core` | tipos, configuração, datas |
| `heraclitus-log` | o log HRKL, a árvore, os segmentos, a cópia a quente |
| `heraclitus-crypto` | cifra por titular, chaves, assinatura |
| `heraclitus-query` | a linguagem de consulta |
| `heraclitus-server` | o serviço: gRPC, HTTP, papéis, vigia, painel |
| `heraclitus-cli` | o comando `heraclitus` |
| `heraclitus-proof` | o conferidor independente |
| `heraclitus-auditor` | o auditor externo |
| `heraclitus-carontes` | a entrada por HTTP e pelo PostgreSQL |
| `heraclitus-delivery` | a entrega a outros sistemas |
| `heraclitus-witness` | a testemunha, e a recolha das assinaturas dela |
| `heraclitus-author` | a chave e a assinatura de quem envia |
| `heraclitus-private` | os dados cifrados antes de enviar, e a busca neles |
| `heraclitus-hsm` | a chave do servidor em um HSM (PKCS#11) |
| `heraclitus-client`, `sdk/` | os clientes em Rust, Python, Java, .NET, Node e Go |
| `heraclitus-http`, `heraclitus-pg` | o HTTP e o PostgreSQL dos programas à parte |
| `heraclitus-raft` | a replicação |
| `heraclitus-sim` | o simulador de falhas de disco, rede e relógio |
| `heraclitus-compliance` | carimbo do tempo, guarda legal, retenção |
| `heraclitus-index-*`, `-retrieval`, `-memtable`, `-activation` | busca, grafo e índices |
| `heraclitus-sentinel`, `-case`, `-content`, `-telemetry-health` | o módulo de segurança |
| `heraclitus-agent`, `heraclitus-agent-gateway` | o módulo de agentes |
| `heraclitus-analytics`, `heraclitus-tier`, `heraclitus-distill`, `heraclitus-gpu` | o que se compila à parte |
| `hume-*` | pesquisa em execução de consultas; não está em uso no produto |

---

## O que ele não faz

- **Não prova que o conteúdo é verdade.** Prova que foi isso que se gravou, e quando o servidor diz
  que foi.
- **Não impede quem controla a máquina de destruir tudo.** Torna a mudança visível para quem guardou
  um comprovante, roda um auditor ou tem testemunhas. Quem não tem nenhum dos três não tem como perceber.
- **Não assina com ICP-Brasil.** A assinatura de quem envia usa uma chave que a sua instituição
  reconhece. Um documento já assinado com certificado pode ir no conteúdo do registro.
- **Não apaga registros.** Pelo prazo ou a pedido do titular sai o conteúdo; o lugar do registro no
  histórico fica, porque é ele que sustenta as provas.
- **Não apaga o que está em cópias antigas.** O prazo de guarda vale no servidor; o das cópias é de quem
  as guarda.
- **Não divide a máquina entre os bancos.** Eles não se leem, mas partilham memória e disco. Os limites
  por cliente ajudam; para garantir recursos, rode um servidor por órgão.
- **Não mantém todos os índices em disco.** Os de atributos ficam em arquivos, com uma parte recente na
  memória: na carga de 20 milhões de registros, a memória do servidor ficou entre 0,87 e 1,20 GB. Nos
  módulos de busca e de grafo, os índices ficam na memória.
- **Não substitui o seu banco relacional.** Ele fica ao lado, guardando o que aconteceu.

---

## Compilar e testar

Precisa do [Rust](https://rustup.rs); a versão certa é escolhida pelo `rust-toolchain.toml`.

```bash
cargo build --release -p heraclitus-server -p heraclitus-cli -p heraclitus-proof -p heraclitus-auditor -p heraclitus-carontes \
  -p heraclitus-delivery -p heraclitus-witness -p heraclitus-author -p heraclitus-private
cargo build --release -p heraclitus-server --features full      # a edição completa
cargo test --workspace --all-features
```

Com todas as features, os testes do HSM precisam dos pacotes `softhsm2` e `opensc`. Os do PostgreSQL só
rodam se ele estiver instalado.

A CI roda, a cada mudança, os testes nas duas edições e nos dois modos de compilação, o Clippy sem
avisos, testes de queda no meio de uma gravação, os clientes das cinco linguagens contra um servidor de
verdade, a instalação em Linux, a imagem com TLS e testes de entrada aleatória nos leitores de formato. As
propriedades centrais do log, do relógio e da árvore têm também [provas formais em Lean](lean/README.md).

Um **simulador** corre o log e o cluster inteiros em um processo só, com disco, rede e relógio falsos, e
provoca quedas de energia, gravações pela metade, mensagens perdidas ou trocadas e relógios que saltam. Cada
rodada sai de uma semente: um defeito que ele ache repete-se igual em qualquer máquina.

```bash
RUSTFLAGS="--cfg tokio_unstable" cargo run --release -p heraclitus-sim --features simulacao -- --quantas 1000 --todas
RUSTFLAGS="--cfg tokio_unstable" cargo run --release -p heraclitus-sim --features simulacao -- --cluster --quantas 1000 --todas
```

O `heraclitus-qualifier`, que vem no pacote de cada release, repete na sua máquina os testes de carga e de queda:

```bash
heraclitus-qualifier crash-loop --server-binary /usr/local/bin/heraclitus-server \
  --root /tmp/quedas --cycles 20 --concurrency 8 --durability always --report quedas.json
```

---

## Documentação

| | |
|---|---|
| [Guia de migração para a versão 4](docs/md/MIGRACAO_v4.md) | o que muda para quem vem da 3 |
| [Formato das provas](docs/md/FORMATO_DAS_PROVAS.md) | para conferir sem o nosso programa |
| [Testemunhas](docs/md/TESTEMUNHAS.md) | outra instituição confirma o histórico |
| [Assinatura de quem enviou](docs/md/ASSINATURA_DE_AUTORIA.md) | chaves, troca, perda e o que a prova mostra |
| [Dados privados](docs/md/DADOS_PRIVADOS.md) | cifrar antes de enviar, e procurar |
| [Entrega a outros sistemas](docs/md/ENTREGA.md) | por HTTP e em PostgreSQL |
| [Chave em HSM](docs/md/HSM.md) | o que o equipamento precisa ter |
| [Reparo do disco](docs/md/REPARO.md) | com outro servidor ou com uma cópia |
| [Procedimentos de operação](docs/runbooks/README.md) | instalar, atualizar, copiar, restaurar, trocar um nó, responder a um incidente |
| [Configuração](config.toml.example) | todas as chaves |
| [Clientes](sdk/README.md) | Python, Java, .NET, Node e Go |
| [Bancos isolados e retenção](docs/md/BANCOS-E-RETENCAO.md) | as decisões e os comandos |
| [Monitoramento](docs/md/MONITORAMENTO.md) | medidas, painel do Grafana, alertas e log em JSON |
| [Agentes de IA](docs/agent/quickstart.md) | o módulo `agent` |
| [Glossário](docs/md/GLOSSARIO.md) | os termos técnicos, explicados para quem não é da área |
| [Especificações](docs/md/SPEC-new/STATUS.md) | o estado de cada uma |
| [O que falta para produção regulada](docs/BLOQUEIOS-PRODUCAO.md) | e de quem depende |
| [Notas da versão 6.0.1](docs/md/RELEASE_NOTES_v6.0.1.md) | |
| [Notas da versão 6.0.0](docs/md/RELEASE_NOTES_v6.0.0.md) | |
| [Notas da versão 5.0.0](docs/md/RELEASE_NOTES_v5.0.0.md) | |
| [Notas da versão 4.1.1](docs/md/RELEASE_NOTES_v4.1.1.md) | |
| [Notas da versão 4.1.0](docs/md/RELEASE_NOTES_v4.1.0.md) | |
| [Notas da versão 4.0.0](docs/md/RELEASE_NOTES_v4.0.0.md) | |

## Segurança

Encontrou uma falha? Não abra uma issue pública: siga a [política de segurança](SECURITY.md).

## Licença

[GPL-2.0-only](LICENSE), com uma [exceção](GPL-EXCEPTION.md) que permite ligar e distribuir o
programa junto com bibliotecas sob a Apache 2.0. Pode usar, estudar, modificar e redistribuir, nos
termos delas.

Os clientes para Java, .NET, Node, Go e Python, em [`sdk`](sdk), são a parte que entra no seu programa
e estão sob a Apache 2.0: pode usá-los num programa de código aberto ou fechado.

## Autoria

**Jose R F Junior** · web2ajax@gmail.com

Para citar em trabalhos acadêmicos, use [CITATION.cff](CITATION.cff).
