# O formato das provas

O que está num comprovante, num pacote de evidência e num estado assinado do
HeraclitusDB, com o detalhe que chega para escrever um conferidor noutra linguagem
sem ler o código do banco. O `heraclitus-verify` foi escrito assim: não partilha uma
linha com o servidor.

Em `crates/heraclitus-proof/vetores` há provas boas e 28 estragadas, com o resultado
que cada uma tem de dar.

## O que fica provado

Com um pacote e a chave pública da base, obtida por outro canal, fica provado que
**quem tem a chave privada assinou um histórico em que este registro, com estes bytes,
está nesta posição**.

Com dois estados, fica provado que o segundo só acrescentou ao primeiro.

Não fica provado:

- que o conteúdo é verdade, ou que quem o gravou é quem diz ser;
- a data. A hora é a do relógio do servidor; quem precisa dela de outra fonte usa o
  carimbo do tempo;
- que todos veem o mesmo histórico. Um servidor desonesto pode mostrar um a cada um,
  até dois auditores compararem os seus estados (`heraclitus-auditor compare`);
- que nada foi omitido **antes** do primeiro estado que alguém guardou.

## 1. O registro canónico

Os bytes de um registro, por esta ordem. Os inteiros são little-endian; `varint` é
LEB128 sem sinal, na forma mais curta; `blob` é um `varint` com o tamanho e os bytes;
`texto` é um `blob` em UTF-8; `opcional` é um byte `0`, ou `1` seguido do valor.

| campo | tipo | |
|---|---|---|
| `lsn` | u64 | a posição no log |
| `hlc` | u64 | o relógio na gravação: milissegundos desde 1970 nos 48 bits de cima, contador nos 16 de baixo |
| `meta` | 16 bytes | |
| `id` | 16 bytes | o identificador do evento; em texto, um ULID |
| `ts_hlc` | u64 | |
| `agente` | texto | `agent_id` |
| `sessao` | texto | `session_id` |
| `tipo` | u8 | 1 Observation, 2 Action, 3 Message, 4 RetrievalFeedback, 5 FactDerived, 6 DemotionReceipt, 8 SystemMetric; 7 é seguido de um `texto` com o nome |
| `conteudo` | blob | |
| `vetor` | opcional | três listas, cada uma um `varint` e outros tantos f32 |
| `atributos` | lista | um `varint` com quantos, e cada um dois `texto`; chaves por ordem de bytes, sem repetir |
| `pais` | lista | um `varint` com quantos, e cada um 16 bytes |
| `valido_de` | opcional u64 | milissegundos desde 1970 |
| `valido_ate` | opcional u64 | |

Um registro tem de acabar aqui. Bytes a mais, um `varint` comprido, atributos fora de
ordem ou um tipo desconhecido fazem dele ilegível.

O **resumo** do registro é

```text
resumo = BLAKE3("HRKL6:CANONICAL_RECORD:V1" || registro)
```

## 2. A árvore

É a do RFC 9162 (a mesma do RFC 6962), com SHA-256, sobre todos os registros da base
por ordem de LSN. O dado de cada folha é o resumo do registro:

```text
folha = SHA-256(0x00 || resumo)
nó    = SHA-256(0x01 || esquerda || direita)
```

A folha 0 é o registro de LSN `base-lsn`; o índice de um registro é `lsn - base-lsn`. As
provas de inclusão e de consistência conferem-se com os algoritmos das secções 2.1.3.2
e 2.1.4.2 do RFC 9162. A raiz da árvore vazia é `SHA-256("")`.

## 3. O estado assinado

É uma nota [`signed-note`](https://c2sp.org/signed-note) com um
[`tlog-checkpoint`](https://c2sp.org/tlog-checkpoint), ambos do C2SP:

```text
heraclitusdb/ba192d7c31f77cc09a4fb8ab8b722a9a
5
<raiz, em base64>
base-lsn 0
time 2026-12-30T21:19:35.009Z

— heraclitusdb/ba192d7c31f77cc09a4fb8ab8b722a9a <base64>
```

1. a origem, `heraclitusdb/` e o identificador da base;
2. quantos registros tem;
3. a raiz da árvore com esses registros, em base64;
4. linhas de extensão: `base-lsn` é obrigatória, `time` é informativa, e as que não se
   conhecem ignoram-se;
5. uma linha vazia, e uma linha por assinatura, que começa por `— ` (U+2014 e um
   espaço).

O texto assinado vai do princípio ao fim da última linha antes da linha vazia,
incluindo esse `\n`. O base64 de uma assinatura são 4 bytes de identificação da chave e
64 da assinatura Ed25519. Assinaturas de outras chaves ignoram-se; tem de haver uma,
válida, da chave que se conhece. A origem tem de ser o nome dessa chave.

A **chave pública** escreve-se `nome+identificação+base64(0x01 || 32 bytes)`, e

```text
identificação = 4 primeiros bytes de SHA-256(nome || "\n" || 0x01 || 32 bytes)
```

em hexadecimal na chave escrita, e em bytes na assinatura.

## 4. O pacote de evidência

Um objeto JSON. Um comprovante é um pacote com um registro. Um campo desconhecido, ou
outro `format`, faz dele ilegível: quem confere não pode dizer que sim a uma coisa que
não percebeu.

```json
{
  "format": "heraclitusdb/evidence/v1",
  "state": "<a nota da secção 3>",
  "records": [
    { "record": "<registro canónico, em base64>",
      "path": ["<nó, em hexadecimal>", "..."],
      "opening": { "salt": "<16 bytes, em hexadecimal>",
                   "record": "<registro em claro, em base64>" } }
  ]
}
```

Para conferir:

1. a assinatura de `state` (secção 3);
2. há pelo menos um registro, e nenhum LSN vem duas vezes;
3. para cada um, ler o registro canónico, calcular o resumo, e conferir a inclusão no
   índice `lsn - base-lsn`, com o tamanho e a raiz do estado, por `path`;
4. a abertura, se houver.

Tudo o que se mostra tira-se de `record`. O pacote não traz uma segunda cópia legível,
que alguém pudesse trocar.

### Registros cifrados

Com cifra em repouso, o que está no log, e na árvore, é o registro cifrado: tem o
atributo `__heraclitus_encrypted_fields_v1`, e o conteúdo e os outros atributos não se
leem. Traz em claro um compromisso com o registro original:

```text
__heraclitus_commitment = hex(BLAKE3("HRKL6:COMMITMENT:V1" || sal || registro em claro))
```

`opening` abre-o: `sal` e o registro em claro, nos bytes da secção 1, com `lsn` a zero.
Confere-se que o resultado é igual ao atributo, e que `id`, `agente` e `sessao` são os
do registro provado. Uma abertura num registro que não está cifrado é erro.

Sem `opening`, prova-se que o registro existe, e não o que diz. É assim que fica a prova
de um titular apagado: o servidor já não a consegue abrir. Uma cópia com a abertura que
alguém tenha guardado continua a abrir-se.

### Registos descartados

Quando a retenção deita fora o conteúdo de um registo, a folha dele continua na árvore.
Em vez de `record` vem o que ficou:

```json
{ "discarded": { "lsn": 7, "record_hash": "<resumo da secção 1, em hexadecimal>" },
  "path": ["..."] }
```

Confere-se a inclusão com esse resumo e esse LSN. Prova que ali esteve um registo com
aquele resumo, e quem tenha guardado uma cópia vê se é a mesma. Um pacote pedido antes do
descarte continua a conferir sem mudar nada. Um registo traz `record` ou `discarded`,
nunca os dois.

## 5. A continuidade

`GET /v1/state?known_size=5`, ou `SignedState` por gRPC:

```json
{
  "format": "heraclitusdb/consistency/v1",
  "from_size": 5,
  "state": "<a nota de agora>",
  "proof": ["<nó, em hexadecimal>", "..."],
  "key_rotations": ["<nota de troca>", "..."]
}
```

Quem tem guardado um estado de `m` registros confere, por esta ordem:

1. as trocas de chave, a partir da chave que conhece (abaixo);
2. a assinatura de `state`;
3. o novo não é mais pequeno: se for, **o histórico encolheu**;
4. o `base-lsn` é o mesmo, e a prova de consistência entre as duas raízes confere: se
   não, **o histórico foi reescrito**.

Um `from_size` diferente de `m` é uma resposta a outra pergunta, e não prova nada.

### Trocar de chave

```text
heraclitusdb key rotation v1
<chave pública antiga>
<chave pública nova>
time 2026-12-30T21:19:36.000Z

— <nome> <assinatura da antiga>
— <nome> <assinatura da nova>
```

Só se aceita com as duas assinaturas, e só se a antiga for a que se conhece e o nome for
o mesmo. As trocas aplicam-se por ordem; as que não partem da chave conhecida ignoram-se.

Um pacote de evidência não traz as trocas: quem confere um pacote assinado pela chave
nova precisa dela, e chega lá por um estado.

Se a chave antiga foi roubada, uma troca assinada por ela não vale nada: a chave nova
tem de chegar aos auditores por outro canal.

## Versões

`v1` não muda. Uma mudança incompatível será `v2`, e um conferidor de `v1` recusa-a.
