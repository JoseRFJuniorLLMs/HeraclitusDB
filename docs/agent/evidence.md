# Evidence Bundle — o pacote pericial

SPEC-0074 §17 e §18.

## O que é

Um ZIP que um perito abre numa máquina que não é a nossa, sem rede, sem o
Heraclitus instalado, e a partir do qual decide uma coisa: **este histórico foi
alterado depois de gravado, sim ou não?**

## Layout

```text
evidence-<bundle-id>.zip
├── manifest.json          autoritativo: selecção, digests, raízes lógicas
├── timeline.ndjson        uma evidência completa por linha, com o seu LSN
├── identities.json        agentes, humanos e delegações distintos
├── tool-calls.json        o trio Requested -> Started -> Finished reconstruído
├── approvals.json         aprovações humanas e a que assunto se ligam
├── policy-decisions.json  decisões de policy com proveniência
├── roots.json             raízes lógicas dos segmentos tocados
├── proofs/
│   └── <evidence-id>.json prova de inclusão de Merkle por registro
├── attestations/
│   └── README.txt         estado da ancoragem RFC 3161
├── SHA256SUMS             conveniência: `sha256sum -c`
└── README.txt             como verificar, e o que o pacote prova
```

### Três decisões de formato

1. **NDJSON e JSON, não um formato binário nosso.** Se o verificador
   desaparecesse, um perito com Python ainda leria tudo.
2. **Os digests estão em dois sítios.** `manifest.json` é a prova;
   `SHA256SUMS` é a conveniência que `sha256sum -c` já sabe ler. O verificador
   recusa o pacote se os dois discordarem.
3. **ZIP com método STORE, sem compressão.** É o único método que qualquer
   leitor de ZIP suporta desde 1989. Para um artefacto pericial, a
   transparência ganha ao tamanho.

## Exportar

```bash
# tudo
heraclitus agent export /var/lib/heraclitus --to evidence.zip

# um run
heraclitus agent export /var/lib/heraclitus --to evidence.zip --run run-abc123

# uma janela de tempo (nanos Unix)
heraclitus agent export /var/lib/heraclitus --to evidence.zip \
  --from 1757800000000000000 --until 1757900000000000000
```

Pela API:

```bash
curl -X POST http://localhost:8080/api/v1/agent/evidence/export \
  -H 'Content-Type: application/json' \
  -d '{"run_id":"run-abc123"}'
```

A escrita é **atómica**: escreve-se para `<destino>.zip.tmp` e só depois se
renomeia. Um bundle interrompido a meio nunca aparece como concluído.

## Verificar

```bash
heraclitus agent verify evidence.zip
heraclitus agent verify evidence.zip --json
```

O verificador faz, por esta ordem:

1. **Digests.** Cada ficheiro declarado existe e bate. E cada ficheiro presente
   está declarado — sem esta segunda metade, acrescentar um ficheiro ao ZIP
   passaria despercebido.
2. **Registros.** A timeline tem o número de registros que o manifesto declara.
3. **Provas.** Cada prova fecha contra a raiz que declara e a raiz está em
   `roots.json` e no manifesto.
4. **Conteúdo.** A prova traz o registro tal como está gravado
   (`record_payload`). O verificador recalcula a folha a partir dele e compara
   o texto da timeline com o que lá está. É esta ligação que torna detectável a
   troca de um texto por quem refaz digests, manifesto e resumos.
5. **Resumos.** `identities.json`, `tool-calls.json`, `approvals.json` e
   `policy-decisions.json` são recalculados da timeline e têm de coincidir.
6. **Proveniência.** Pais em falta, decisões de policy sem proveniência
   completa, aprovações sem ligação ao assunto.

### Com cifra em repouso

O registro gravado está cifrado, e o pacote leva-o assim: a chave do agente
nunca sai da base. O texto liga-se à folha por um compromisso
`H(sal || hash da evidência)` que fica em claro no registro; o pacote traz o sal.
Depois de um crypto-shred o sal deixa de existir, e o compromisso que resta não
permite confirmar um palpite sobre o conteúdo.

Registros cifrados gravados por versões sem compromisso saem `PARTIAL`: a prova
de inclusão vale, e a ligação ao texto não se consegue verificar fora da base.

### A raiz tem de vir de fora

Um pacote inteiramente fabricado, com a sua própria árvore, fecha contra a sua
própria raiz. Nada lá dentro o denuncia. Guarde a raiz por outro caminho, por
exemplo a que `admin seal` devolve ou a que consta de um recibo, e compare:

```bash
heraclitus agent verify evidence.zip --expected-root <raiz em hex>
```

Sem `--expected-root` o relatório diz `Root trust: SELF-DECLARED`: o pacote é
coerente, e a origem fica por confirmar.

### Pacotes de versões anteriores

Não trazem o registro gravado e por isso saem `PARTIAL`, com a explicação no
relatório. Se a base ainda existir, exporte de novo.

### Códigos de saída

```text
0 VERIFIED               4 PROOF_FAILURE
2 INVALID_BUNDLE         5 UNSUPPORTED_VERSION
3 DIGEST_MISMATCH        6 INCOMPLETE_SELECTION
                         7 ATTESTATION_FAILURE
```

São contrato. Um script pericial gateia com eles.

### Sem o binário

```bash
unzip -d bundle evidence.zip
cd bundle && sha256sum -c SHA256SUMS
```

Isto confere os digests. As provas de Merkle exigem o verificador — ou uma
reimplementação do acumulador canónico do HRKL v6, que está especificado na
SPEC-0050 §16–§18.

## `VERIFIED`, `PARTIAL`, `UNVERIFIED`, `BROKEN`

| estado | significado |
|---|---|
| `VERIFIED` | tudo o que o contrato exige passou |
| `PARTIAL` | evidência válida, mas faltam provas — tipicamente segmentos ainda não selados |
| `UNVERIFIED` | a verificação necessária ainda não correu |
| `BROKEN` | digest, prova ou raiz falhou |

> **"Não verificado" nunca vira "válido" só porque a UI gosta de verde.**

Um bundle exportado imediatamente depois da ingestão sai `PARTIAL`: os registros
ainda vivem no segmento activo, e uma prova de inclusão contra uma raiz que
ainda muda seria inútil. As provas aparecem quando o segmento sela: ao encher
`segment_max_bytes`, ao fim de `v6_seal_interval_secs` (uma hora por omissão) ou
logo, com o comando administrativo `seal`.

## O que um bundle prova, e o que não prova

**Prova:** que os registros incluídos estavam no histórico append-only com o
conteúdo exacto que ali aparece, e que esse histórico não foi alterado depois.

**Não prova:** que as decisões registradas foram correctas. Uma prova de Merkle
válida prova inclusão e integridade; a correcção da decisão é outra pergunta, e
o produto não finge respondê-la.

## Ancoragem no tempo (RFC 3161)

Desligada por omissão:

```toml
[agent_black_box.evidence]
rfc3161 = false
```

Quando desligada, `attestations/README.txt` di-lo por extenso em vez de a pasta
simplesmente não existir — um bundle sem `attestations/` levantaria a pergunta
"foi removida?".

Um recibo de tempo presente numa prova é contado à parte como **não
verificado**: este comando não valida tokens RFC 3161.

As provas de Merkle continuam válidas sem ancoragem: provam **integridade e
inclusão**, não a hora.

## Tecto

Por omissão, 200 000 registros por bundle:

```toml
[agent_black_box.evidence]
max_bundle_records = 200000
```

Um `export` sem tecto sobre um log grande é uma forma acidental de negação de
serviço a si próprio.
