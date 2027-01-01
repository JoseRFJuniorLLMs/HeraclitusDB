# HeraclitusDB v4.1.0

Data: 2027-01-01. Linux apenas (o suporte a Windows foi removido nesta linha).

## O que há de novo

**Índices em disco — a carga de 20 milhões fecha**

- Os índices de atributos e o grafo deixaram de viver inteiros na RAM. Segmentos selados ficam
  em disco, compactados (postings delta-varint, bloom, índice esparso); na memória fica só o
  segmento ativo, com teto em bytes, e o grafo enxuto.
- Provado em carga real: **20.000.000 de registros** (PostgreSQL → intake → HeraclitusDB) numa
  máquina de 7,8 GB, com a RAM do servidor entre **0,87 e 1,20 GB**. Antes, a mesma carga morria
  por falta de memória em 5,3 milhões e nem o boot subia acima de 7,3 milhões.
- A carga sobreviveu a kill -9 forçado e a três reinícios da máquina sem perder nem duplicar
  registros. Boot com os 20 milhões: 2m46s.
- Exportação para datalake conferida: Parquet/Iceberg/Delta gerados a partir da base de
  20 milhões, com **20.000.000 de linhas** verificadas por leitura independente.
- Replicação Raft provada em cluster de 3 nós: escrita replicada e legível nos três.

**Auditoria: defeitos reproduzidos e corrigidos**

- Uma auditoria recursiva do código (~348 iterações) seguida de reprodução executada: cerca de
  **48 defeitos foram reproduzidos com teste que falhava antes e corrigidos** — integridade do
  índice selado (CRC, hash estável, limites validados), replay sem materializar o segmento
  inteiro, consulta de atributo paginada, CSRF/DNS-rebinding no REST local, padrões de rede em
  loopback, bypass de policy no gateway de agentes e no Sentinel, DECIDE/ADAPT acima de
  250 mil eventos, Raft, backup/restore, lakehouse, compliance, forense e auditor.
- Quatro hipóteses da auditoria **não foram reproduzidas** e, por isso, não foram corrigidas;
  estão registradas na issue #53 com o que foi tentado.

**Carontes, o novo nome do intake**

- Decisão tomada: o intake passa a se chamar **Carontes** (o barqueiro que atravessa os dados
  do PostgreSQL para o HeraclitusDB). A renomeação da crate/binário
  (`heraclitus-intake` → `heraclitus-carontes`, mantendo o nome antigo como alias de
  compatibilidade) entra em commit próprio logo após esta versão.

## O que fica para a 4.2.0

Quatro defeitos provados cuja correção é decisão de desenho, registrados na issue #53:

1. Orçamento global de memória das views (hoje só o índice de atributos tem teto).
2. Compactação de segmentos (o fan-out por segmento derruba a vazão em bases grandes).
3. Autenticação do Raft entre nós (HMAC/mTLS).
4. Manifesto de backup assinado.

Nada aqui promete o que não foi medido: os números acima são da carga e dos testes executados
nesta versão, na máquina descrita.
