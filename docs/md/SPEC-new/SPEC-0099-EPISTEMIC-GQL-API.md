# SPEC-0099 — Epistemic GQL, API & MCP

**Status:** PROPOSED · **Priority:** P1 · **Parent:** 0095 · **Depends:** 0096–0098.

## Objetivo
Expor workspace, crenças, evidências, contradições, histórico e promoção através do pipeline real de GQL/API/MCP.

## Auditoria prévia obrigatória
Mapear gramática Pest, regras de identificadores/números, AST, lowering, planner, executor, autorização/tenant filters, transport e MCP. AST com comando declarado não prova implementação ponta a ponta.

## Sintaxe ilustrativa
```sql
CREATE WORKSPACE ws OPTIONS (ttl = '5m');
FORK WORKSPACE ws AS ws_alt;
SIMULATE IN ws ADD EDGE (claim_a)-[:SUPPORTS]->(evidence_b);
SCORE WORKSPACE ws USING 'policy.default';
SHOW BELIEFS WHERE status = 'CONTESTED';
WHY CLAIM claim_123;
EVIDENCE FOR CLAIM claim_123;
CONTRADICTIONS FOR CLAIM claim_123;
IMPACT OF RETRACTING evidence_456;
PREPARE PROMOTION FROM WORKSPACE ws;
COMMIT PROMOTION promotion_789;
ABORT WORKSPACE ws;
```
Ajustar à gramática e convenções reais; cada comando exige semântica e testes completos.

## Semântica
CREATE/FORK: snapshot, tenant, TTL, quotas. SIMULATE: workspace-only e read-only fora dele. SCORE: score decomposto, evaluator/policy version e incerteza. WHY/EVIDENCE/CONTRADICTIONS: provenance e temporalidade. IMPACT: read-only com budgets. PREPARE: plano imutável com base e expiry. COMMIT: revalidação, autorização, idempotência e receipt. ABORT: idempotente.

## Segurança
Tenant scope no planner/executor; capabilities específicas para mutações; workspace ID não é credencial; PREPARE/COMMIT não herdam autorização de leitura; timeouts e budgets; MCP com schemas estritos, sem execução arbitrária.

## MCP tools propostas
workspace_create/fork/apply/inspect/score/abort; belief_explain/evidence/contradictions/retraction_impact; promotion_prepare/commit/status. Todas chamam serviço interno compartilhado, não duplicam lógica.

## Erros estáveis
NotFound, TenantMismatch, Unauthorized, Expired, QuotaExceeded, StaleBase, Conflict, InvalidTransition, PolicyDenied, EvidenceMissing, NonCanonicalPayload, CommitUnknown, UnsupportedFeature.

## Aceite
Parser→AST→planner→executor→API/MCP cobertos; nenhum comando fictício; tenant isolation comprovado; provenance e uncertainty expostos; mutações autorizadas/auditadas/idempotentes.