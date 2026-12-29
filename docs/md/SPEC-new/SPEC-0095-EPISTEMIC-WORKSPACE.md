# SPEC-0095 — Epistemic Workspace & Speculative Branches

**Design status:** Approved for publication · **Implementation status:** NOT IMPLEMENTED (no code or test claim).

> Esta SPEC define contratos e requisitos. O HeraclitusDB permanece uma base de memória e auditoria: agentes externos fazem raciocínio, geração, escolha de ações e uso de ferramentas. O banco persiste registros, proveniência, versões e resultados; não é um agente autônomo.

**Priority:** P0 · **Targets:** heraclitus-core, memtable, server, sentinel.

## Objetivo e limite de responsabilidade
Definir workspaces voláteis para que um agente externo prepare hipóteses sem contaminar o histórico canônico. O workspace é um overlay temporário de leitura/escrita isolado; não raciocina, não chama ferramentas, não executa código e não decide o que deve ser promovido.

## Invariantes
- Operações especulativas não escrevem HRKL, não alteram MAIN e não acionam ferramentas.
- Promoção explícita e autorizada é o único caminho para persistência; toda gravação durável passa pelo CanonicalSink existente.
- Preservar HRKL v6, CanonicalRecordCodecV1, golden vectors e discriminantes de EventKind. Eventos v1 usam Custom namespaced/versionado; não inserir variantes no enum.
- Metadados internos usam exatamente o prefixo `__heraclitus_` (dois underscores). `_agent`, `_kind` e `_agent_ev` permanecem pseudo-campos reservados; não os reutilizar.
- Reutilizar Episode::resident_bytes(), EventId, Lsn e HLC existentes; sem IDs ou relógios paralelos sem ADR.
- Respeitar limites de admissão, isolamento por tenant e políticas existentes.

## Modelo e ciclo de vida
Descriptor candidato: branch_id, parent, tenant, actor, base_lsn, base_state_hash, created_hlc, TTL, quotas, policy/engine version e estado. Estados: Open, Frozen, Prepared, Committed, Aborted, Expired, Rejected. Transições terminais devem ser idempotentes.

API conceitual: create, fork, apply, inspect, score, abort, prepare_promotion, commit_promotion, status. Ajustar tipos e assinaturas aos padrões Rust/async/erro reais após auditoria do código.

## Overlay e limites
Leitura = snapshot MAIN em base_lsn + deltas ancestrais capturados no fork + delta local - retrações locais. Siblings são isolados. CoW/overlay ou estrutura persistente deve ser escolhida por benchmark; não prometer O(1) sem prova. Aplicar quotas por branch e globais para bytes/operações/nós/forks/profundidade, TTL, backpressure, cancelamento e limites de travessia. Contabilizar resident_bytes e overhead. EBR é opcional, apenas se a estratégia de ownership exigir.

## Promoção auditável
Prepare cria plano imutável com digest, base LSN/hash, seleção exata, referências de evidência, rationale fornecido pelo agente, actor/tenant, versões de policy/engine, idempotency key e expiry. Commit revalida tenant, capability, Sentinel gate, política, TTL, base e evidências. Base stale => Conflict, nunca rebase silencioso. Append no CanonicalSink é o commit point; projeções reconstruíveis atualizam depois. Timeout ambíguo => CommitUnknown resolvido por idempotency key; retry não duplica. Receipt comprova registro e integridade, não a verdade externa da proposição.

Gravar apenas seleção promovida e receipt `Custom("epistemic.branch_commit")`. Descartados permanecem voláteis; contagens agregadas só se policy permitir.

## Segurança e aceitação
ReaderPayload DATA_ONLY não pode criar, alterar, retrair, preparar ou commitar; negar com zero side effect (`upstream_delta=0`). Sem tools, rede, shell, secrets ou alteração de policy. Testar isolamento sibling/tenant, snapshot, TTL, quotas, concorrência, stale base, revogação, crash antes/depois append, CommitUnknown, retries, golden fixtures HRKL e regressão do caminho MAIN.
