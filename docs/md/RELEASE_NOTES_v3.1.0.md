# HeraclitusDB v3.1.0 — conferência que se sustenta sozinha

Data: 2026-12-30. Recomendamos a atualização a quem usa Evidence Bundles, as
ferramentas de conferência da linha de comando ou provas de inclusão.

## O que foi corrigido

- **Evidence Bundle.** `heraclitus agent verify` passa a ligar o texto de cada
  registo à folha de Merkle provada, em vez de confiar no que a prova declara
  sobre ele. Também recalcula os resumos (identidades, ferramentas, aprovações
  e decisões) a partir da timeline, e recusa registos a mais, repetidos ou
  ilegíveis. Funciona com cifra em repouso, sem que a chave saia da base.
- **Um servidor por pasta.** O log ganha uma trava exclusiva entre processos.
  Um segundo servidor, ou uma ferramenta que escreva, é recusado com uma
  mensagem clara enquanto o primeiro estiver aberto.
- **TLS.** Com um certificado configurado, o servidor não arrancava. Como o TLS
  é obrigatório fora do loopback, o gRPC não atendia outra máquina. Volta a
  atender, com e sem certificado de cliente.
- **Conferência na linha de comando.** `verify`, `log-inspect`, `anchor` e
  `verify-receipts` leem o formato HRKL v6, aceitam a pasta de dados ou a do
  log, não escrevem na base e saem com código 1 quando não há nada para
  conferir.
- **Selagem do segmento.** Só um segmento selado tem prova de inclusão, e até
  aqui ele só fechava ao encher `segment_max_bytes`.

## O que há de novo

- `v6_seal_interval_secs` (`HERACLITUS_V6_SEAL_INTERVAL`, 3600 por omissão, 0
  desliga): sela o segmento quando o registo mais antigo dele passa essa idade.
- Comando administrativo `seal` (papel Admin) e `client.seal()` no SDK Python:
  sela já e devolve o intervalo de LSN e a raiz.
- `heraclitus agent verify --expected-root <hex>`: compara a raiz do pacote com
  uma obtida por outro caminho. Sem ela, o relatório diz que a raiz é
  autodeclarada, porque um pacote inteiramente fabricado também é coerente.

## O que muda ao atualizar

- **Formato em disco:** igual. Uma base da 3.0.6 abre sem migração, e a 3.0.6
  abre uma base escrita pela 3.1.0. Aparece um ficheiro vazio
  `.heraclitus.lock` na pasta do log; é inofensivo e não se apaga com o
  servidor a correr.
- **Sistemas de ficheiros sem trava** (algumas montagens de rede) são
  recusados no arranque.
- **Pacotes exportados por versões anteriores** passam de `VERIFIED` para
  `PARTIAL`: não trazem o registo gravado, que é o que permite conferir o
  texto. Se a base ainda existir, exporte de novo.
- **Códigos de saída:** `verify`, `log-inspect`, `anchor` e `verify-receipts`
  devolvem 1 numa pasta sem log, sem registos ou sem recibos. Antes devolviam
  0. Reveja scripts que contavam com isso.
- **Recibos de tempo num pacote** são listados como não verificados pelo
  `agent verify`, que não valida tokens RFC 3161. Use `verify-token`.
- **Mais segmentos pequenos** numa base de pouco movimento: no máximo um por
  hora com o valor por omissão.
- O SDK Python e os clientes gRPC da 3.0.6 continuam a funcionar.
