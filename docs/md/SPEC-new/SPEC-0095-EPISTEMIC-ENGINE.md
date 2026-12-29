# SPEC-0095 — Heraclitus Epistemic Engine (HEE)

**Status:** PROPOSED · **Priority:** P0 · **Target:** próxima versão · **Normative:** MUST/SHOULD/MAY.

## 1. Objetivo
Adicionar memória epistêmica para agentes: Claims, Evidence, Hypotheses, Beliefs, contradições, dependências, incerteza e decisões auditáveis de promoção/retração.

## 2. Não objetivos
Não criar AGI, consciência ou verdade objetiva; não substituir HRKL, grafo temporal ou índice vetorial; não inferir causalidade Pearl sem Structural Causal Model; não executar código gerado pelo LLM em produção.

## 3. Princípios
- HRKL append-only continua fonte canônica; índices/projeções são reconstruíveis.
- Hipótese, crença e fato observado são tipos semanticamente distintos.
- Promoção registra aceitação contextual por política, nunca verdade absoluta.
- Retração/correção geram novos eventos; histórico nunca é reescrito.
- Toda decisão inclui evidências, proveniência, policy/engine version, ator, tenant e tempo lógico.
- Falha, ausência de dados ou conflito não podem ser interpretados como suporte.
- Segurança e autorização passam pelos mecanismos existentes (Agent Gateway/Sentinel).

## 4. Arquitetura
```text
Agent / MCP -> Identity + Policy + Sentinel -> Epistemic API
                                              | Workspace
                                              | BeliefGraph / TMS
                                              | Query / Explanation
                                              v
                                      Promotion Coordinator
                                              v
                                       HRKL append-only
                                              v
                                      Rebuildable projections
```

## 5. Modelo
- Claim: proposição normalizada, escopada e identificável.
- Evidence: observação/artefato que suporta, refuta ou contextualiza.
- Source: origem autenticada ou declarada; confiabilidade é separada da evidência.
- BeliefAssessment: avaliação por agente, política e instante lógico.
- Derivation: regra e dependências de inferência.
- Hypothesis: claim temporário em workspace.
- Contradiction: incompatibilidade sob escopo comum.
- Policy: regras versionadas de aceitação, revisão, expiração e retração.

Cada entidade persistente tem ID estável, schema_version, tenant/namespace, tempo lógico conforme tipos reais e proveniência.

## 6. Confiança explicável
Expor separadamente suporte evidencial, confiabilidade da fonte, incerteza, conflito, decisão da política, frescor e completude da proveniência. Não reduzir a um confidence escalar sem semântica e calibração documentadas.

## 7. Integração obrigatória
Inspecionar código antes de criar tipos. Reutilizar, quando correto, EventId, FactId, Lsn, HLC real, Episode.parents, FactDerived, GraphIndex, activation, distill e pipeline GQL. Não presumir EntityId/HlcTimestamp nem duplicar índices. Verificar AST, parser, planner e executor: AST existente não comprova funcionalidade ponta a ponta.

## 8. Segurança
Isolamento por tenant no backend; Workspace herda identidade/capabilities; LLM outputs são untrusted; nenhuma hipótese ganha permissão para ferramentas; promoção/retração exigem autorização explícita e fail-closed; aplicar redaction e controles existentes.

## 9. Observabilidade
Métricas de workspaces/expiração/RAM/forks, commits rejeitados, latência de promoção, fan-out/latência TMS, contradições, evidências órfãs, replay, candidatos Dream aceitos/rejeitados.

## 10. Definition of Done
Tipos e contratos integrados; replay determinístico; promoção crash-safe e idempotente; tenant isolation e autorização testados; HRKL v6 byte-compatible; documentação distingue DESIGNED, IMPLEMENTED, TESTED, QUALIFIED e EXTERNALLY ATTESTED.