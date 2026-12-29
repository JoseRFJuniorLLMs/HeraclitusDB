# SPEC-0098 — Epistemic Ledger & HRKL Compatibility

**Status:** PROPOSED · **Priority:** P0 · **Parent:** 0095.

## Objetivo
Persistir Claims, evidências, decisões e retrações sem quebrar HRKL v6, leitores existentes, fixtures ou replay.

## Compatibilidade obrigatória
Não alterar codec canônico, ordem de campos, discriminantes, checksum, framing, compressão ou semântica de eventos existentes. Ler SPEC HRKL, codecs, golden fixtures e migrações antes de codificar. Nunca inserir variante no meio de enum serializado (atenção à ordem de EventKind). Extensões possíveis: payload Custom namespaced e versionado, envelope de extensão, ou nova família de eventos somente com RFC/ADR e versionamento formal.

## Envelope lógico
event_type/schema_version, event_id, tenant/namespace, actor identity, logical time usando HLC real, causation/correlation IDs, refs EventId/FactId/LSN, payload canônico, policy/engine version para decisões e provenance digest. Não criar relógio paralelo.

## Promotion receipt
promotion_id/idempotency_key, workspace/snapshot digest, base_lsn/hash, LSNs persistidos, claims/evidence refs, policy/engine version, actor/tenant, outcome, logical timestamp e integrity result. Receipt atesta que decisão/bytes foram registrados, não a verdade externa do Claim.

## Correções
Correção/retração/supersession são eventos novos relacionados por refs. Consultas históricas reconstroem crença, evidência disponível e política vigente naquele momento. Sem delete físico fora das políticas de retenção/privacidade formalmente existentes.

## Atomicidade
Append é commit; projeções atualizam depois e podem ser reconstruídas. Timeout ambíguo consulta por idempotency key. Retry não duplica. Canonical encoding define ordenação, números, Unicode, timestamps e opcionais; rejeitar NaN/Inf.

## Migração/testes
Feature flag para escrita epistêmica. Logs v6 antigos continuam legíveis; leitores antigos ignoram/rejeitam extensão conforme contrato. Golden fixtures byte-for-byte, round-trip, compatibilidade backward/forward, truncation/corruption, crash em cada fronteira, retry duplicado, replay e referências cross-tenant.

## Aceite
Zero mudança não versionada do formato; fixtures intactas; receipt recuperável após crash; histórico de correção íntegro; sem claims de verdade certificada.