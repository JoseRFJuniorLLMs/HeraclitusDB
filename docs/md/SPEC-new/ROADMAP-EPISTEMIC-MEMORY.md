# HeraclitusDB — Roadmap Epistemic / Cognitive Substrate

**Status:** Draft / Proposed · **Target:** próxima versão após 3.0.6 · **Package:** SPEC-0095–0101
**Source alignment:** análise técnica do material Parbon/Google, confrontada com os arquivos e invariantes do repositório. As propostas não são declarações de implementação.

## Visão
Criar infraestrutura governada para agentes persistentes: memória especulativa isolada, crenças multi-perspectiva, manutenção de justificativas, causalidade baseada em SCM, consolidação procedural e interfaces protegidas. Isto é um substrato para agentes; não é uma alegação de AGI.

## Documentos normativos
| Documento | Escopo | Prioridade |
|---|---|---|
| [SPEC-0095](SPEC-0095-EPISTEMIC-WORKSPACE-SPECULATIVE-BRANCHES.md) | Workspace especulativo / branches | P0 |
| [SPEC-0096](SPEC-0096-SUBJECTIVE-LOGIC-TMS-THEORY-OF-MIND.md) | Lógica subjetiva, Theory of Mind, TMS | P0 |
| [SPEC-0097](SPEC-0097-STRUCTURAL-CAUSAL-MODELS-COGNITIVE-GQL.md) | SCM / do-calculus / Cognitive GQL | P1 |
| [SPEC-0098](SPEC-0098-DREAM-CYCLE-PROCEDURAL-DISTILLATION-NEGATIVE-MEMORY.md) | Dream Cycle, Playbook drafts, Anti-Playbooks | P1 |
| [SPEC-0099](SPEC-0099-VERSIONED-MANIFOLD-AND-EMBEDDING-MIGRATION.md) | Versionamento geométrico e migração de embeddings | P2 |
| [SPEC-0100](SPEC-0100-ENGINE-DECOUPLING-COGNITIVE-MCP-GATEWAY.md) | Desacoplamento incremental e MCP/Gateway | P0 habilitador |
| [SPEC-0101](SPEC-0101-IMPLEMENTATION-RELEASE-PLAN.md) | Execução por agentes, testes e release | P0/P1 |

## Invariantes obrigatórios do repositório
1. EventKind: nunca inserir variante no meio; v1 usa Custom namespaced e versionado, sem alterar discriminantes.
2. HRKL v6: CanonicalRecordCodecV1 e CanonicalSink são autoridade; não criar serializador paralelo nem alterar golden vectors sem ADR/versionamento formal.
3. Attributes: __heraclitus_* para metadados internos; pseudo-campos _agent, _kind, _agent_ev continuam reservados.
4. GQL/Pest: manter prefixos iterativos, sem recursão direta ilimitada; limitar profundidade antes de AST aninhada.
5. Graph/determinism: preservar ordenação determinística/state_hash e provenance; não confundir adjacency com causalidade.
6. Distill: preservar single-flight, rate limits e oráculo exaustivo cluster_com(..., false).
7. Playbooks: reutilizar PlaybookIr/ContentState; drafts não executam; aprovação e gate são obrigatórios.
8. Security: SPEC-0084 auth barrier, SPEC-0092 DATA_ONLY, privacy/redaction e Sentinel fail-closed são fronteiras obrigatórias.
9. STATUS: SPEC começa Draft/Proposed; só declarar implementado/testado com evidência reproduzível.

## Baseline já existente — não reimplementar
- TemporalGraph/M12 já possui EdgeVersion, confidence, source, provenance, polarity, valid_from_lsn e agregação log-odds.
- GraphIndex já deriva adjacência de Episode.parents e oferece provenance/WHY.
- ActivationStore já fornece ativação ACT-R-inspired.
- Distiller já clusteriza embeddings e emite FactDerived; mantém oráculo e limites.
- PlaybookIr já representa conteúdo declarativo e não é executor.
- GQL já tem SIMULATE iterativo, WHY UNTIL, HYPOTHESES e AS OF; verificar parser→AST→planner→executor antes de alegar suporte completo.
- H-VM já possui barreira de quantização em escopo limitado; não assumir que resolve toda determinismo GPU/CPU.

## Ordem de execução
0. Auditoria de baseline, STATUS e ADRs; corrigir conflitos de numeração/escopo.
1. SPEC-0100 habilita seams internos pequenos, auth e contratos sem refatoração big-bang.
2. SPEC-0095 workspace isolado, quotas, promoção idempotente e Sentinel gate.
3. SPEC-0096 opinion + perspectives + TMS; retração append-only e replay.
4. Vertical slice ponta a ponta com HRKL v6 inalterado.
5. SPEC-0097 SCM formal e GQL branch-aware após TMS/workspace estáveis.
6. SPEC-0098 Dream procedural/negative memory com Draft-only e avaliação.
7. SPEC-0099 manifold versioning como trilha P2 independente.
8. Hardening, benchmarks, migração, rollback e release.

## Regra de promoção
Hipótese ≠ evidência ≠ crença ≠ fato persistido ≠ aceitação de policy. Receipt prova que uma decisão foi registrada, não que a proposição é verdadeira no mundo.

**Todos os documentos são propostas.** Não representa implementação, qualificação externa ou certificação.