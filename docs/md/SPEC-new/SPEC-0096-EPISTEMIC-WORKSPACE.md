# SPEC-0096 — EpistemicWorkspace

**Status:** PROPOSED · **Priority:** P0 · **Parent:** 0095.

## Objetivo
Branches especulativos temporários para agentes simularem hipóteses sem persistir cada passo no HRKL. Somente promoção explícita e autorizada cria eventos duráveis.

## API conceitual
```rust
create(request) -> WorkspaceId
fork(id, request) -> WorkspaceId
apply(id, operation) -> StepResult
inspect(id) -> WorkspaceSnapshot
score(id, evaluator) -> ScoreReport
abort(id) -> AbortReceipt
prepare_promotion(id, request) -> PromotionPlan
commit_promotion(plan, authorization) -> PromotionReceipt
```
Adaptar assinaturas ao padrão real Rust/async/erro do repositório; não copiar sem integração.

## Ciclo de vida
Created -> Active -> Frozen -> Prepared -> Committed; saídas alternativas Aborted, Expired, Rejected. Abort e commit idempotentes; commit requer prepare + autorização; workspace fechado não aceita operações.

## Snapshot e isolamento
Registrar workspace_id, parent, tenant, actor, policy_version, base_lsn, base_state_hash, created/expires, quotas, schema/engine version. Usar overlay/COW ou snapshot após benchmark. Definir limites de bytes, nós, operações, forks e profundidade; backpressure por tenant e global. Forks não compartilham mutações.

## Operações P0
Criar/editar Claims temporários, anexar EvidenceRefs, simular relações, consultar e avaliar. Proibido: executar ferramentas externas, efeitos colaterais, mutar HRKL, alterar políticas/configuração ou executar código arbitrário.

## Promoção
Plano imutável inclui digest do snapshot, base LSN/hash, claims/evidências exatos, rationale, policy/engine version, actor/tenant, idempotency key e expiry. No commit, revalidar autorização/política, estado/TTL, integridade e base. Append oficial é ponto de commit; projeções atualizam depois e são reconstruíveis. Resultado ambíguo após timeout é CommitUnknown consultável por idempotency key; retry não duplica eventos. Base stale gera Conflict, nunca rebase silencioso.

## Persistência e falhas
P0 workspaces são voláteis; restart invalida-os. Perda de workspace nunca perde evento canônico. Expiração libera recursos. Testar crash antes/depois de append e antes da projeção.

## Testes/aceite
Tenant e sibling isolation; TTL; fork depth; quota; concorrência commit/abort; stale base; idempotência; crash recovery; replay; bloqueio de efeitos externos. Nenhum step especulativo no HRKL; promoção só após autorização; quotas respeitadas; benchmark de RAM/latência/contenção publicado.