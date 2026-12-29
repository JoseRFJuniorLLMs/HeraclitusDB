# SPEC-0095 — Epistemic Workspace & Speculative Branches

**Status:** Draft / Proposed · **Priority:** P0 · **Targets:** heraclitus-core, memtable, server, sentinel.

## Objetivo
Branches temporários e isolados para planejamento. Operações especulativas não escrevem HRKL, não acionam ferramentas nem contaminam índices MAIN. Só promoção explícita e autorizada gera eventos duráveis.

## Invariantes existentes
- Reutilizar Episode::resident_bytes(), EventId, Lsn e o HLC real; sem IDs/relógios paralelos sem ADR.
- Eventos v1 usam EventKind::Custom("epistemic.<verb>"); não inserir variantes em EventKind. Preservar SystemMetric e discriminantes.
- Atributos técnicos usam __heraclitus_*; pseudo-campos _agent, _kind, _agent_ev continuam reservados.
- Preservar CanonicalRecordCodecV1, golden vectors e a regra do único CanonicalSink.
- Respeitar SPEC-0085, limites de admissão e isolamento por tenant.

## Modelo e ciclo de vida
Descriptor: branch_id, parent, tenant, actor, base_lsn, base_state_hash, created_hlc, TTL, quotas, policy/engine version e estado. Estados: Open, Frozen, Prepared, Committed, Aborted, Expired, Rejected. Transições terminais idempotentes.

API conceitual: create, fork, apply, inspect, score, abort, prepare_promotion, commit_promotion, status. Ajustar assinaturas aos padrões Rust/async/erros reais.

## Overlay
Leitura = snapshot MAIN em base_lsn + deltas ancestrais capturados no fork + delta local - retrações locais. Siblings isolados. CoW/overlay ou estrutura persistente deve ser escolhida por benchmark; não prometer O(1) sem prova.

## Limites
Quotas por branch e globais de bytes/operações/nós/forks/profundidade; TTL, backpressure, cancelamento e travessias limitadas. Contabilizar resident_bytes e overhead. EBR é opcional, apenas se a estratégia de ownership exigir.

## Promoção
Prepare cria plano imutável com digest, base LSN/hash, seleção exata, evidências, rationale, actor/tenant, versões de policy/engine, idempotency key e expiry. Commit revalida tenant, capability, Sentinel gate, política, TTL, base e evidências. Base stale => Conflict, nunca rebase silencioso. Append é commit point; projeções reconstruíveis atualizam depois. Timeout ambíguo => CommitUnknown resolvido por idempotency key; retry não duplica. Receipt comprova registro e integridade, não verdade externa.

Gravar apenas seleção promovida e receipt Custom("epistemic.branch_commit"). Descartados permanecem voláteis; contagens agregadas só se política permitir.

## Segurança e testes
ReaderPayload DATA_ONLY não pode criar, alterar, retrair, preparar ou commitar; negar com zero side effect (upstream_delta=0). Sem tools, rede, shell, secrets ou alteração de policy. Testar isolamento sibling/tenant, snapshot, TTL, quotas, concorrência, stale base, revogação, crash antes/depois append, CommitUnknown, retries, HRKL golden fixtures e regressão no caminho MAIN.