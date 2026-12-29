# HeraclitusDB — Roadmap Epistemic Memory

**Status:** PROPOSED. **Target:** próxima versão do HeraclitusDB. **Package:** SPEC-0095–0101.

## Visão
Adicionar uma camada epistêmica governada para agentes: explorar hipóteses sem poluir o log, avaliar evidências, manter crenças revisáveis, explicar decisões e consolidar candidatos a conhecimento. Isto fornece infraestrutura para agentes persistentes e verificáveis; não é alegação de AGI.

## SPECs normativas
| SPEC | Entrega | Prioridade |
|---|---|---|
| [0095](SPEC-0095-EPISTEMIC-ENGINE.md) | Arquitetura e invariantes | P0 |
| [0096](SPEC-0096-EPISTEMIC-WORKSPACE.md) | Workspaces/branches especulativos | P0 |
| [0097](SPEC-0097-BELIEF-GRAPH-TMS.md) | BeliefGraph e Truth Maintenance | P0 |
| [0098](SPEC-0098-EPISTEMIC-LEDGER.md) | Eventos, receipts e compatibilidade HRKL | P0 |
| [0099](SPEC-0099-EPISTEMIC-GQL-API.md) | GQL, API e MCP | P1 |
| [0100](SPEC-0100-DREAM-CONSOLIDATION.md) | Dream Daemon e Anti-Playbooks | P1 |
| [0101](SPEC-0101-IMPLEMENTATION-RELEASE-PLAN.md) | Execução por agentes e release gates | P0/P1 |

## Ordem
1. Inventariar arquitetura real e ADRs (0095).
2. Definir eventos versionados e compatibilidade (0098).
3. Workspace isolado e promoção transacional (0096).
4. BeliefGraph/TMS e retração (0097).
5. API/GQL/MCP (0099).
6. Consolidação em sandbox (0100).
7. Hardening, benchmarks, migração e release (0101).

## Invariantes
HRKL append-only é a autoridade histórica; projeções são reconstruíveis; hipótese não é fato; crença não é verdade; retração é novo evento; promoção exige evidência, política, identidade, autorização e receipt; isolamento por tenant; fail-closed; nenhuma alteração não versionada de HRKL v6; nenhum código LLM gerado executado diretamente.

**Todos os documentos estão PROPOSED.** A existência de SPEC não significa implementação. Atualizar STATUS apenas com evidência de código, testes e CI.