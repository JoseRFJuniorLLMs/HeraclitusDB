# SPEC-0097 — Structural Causal Models & Cognitive GQL

**Status:** Draft / Proposed · **Priority:** P1 · **Targets:** query, index-graph, server. **Depends:** SPEC-0095/0096, SPEC-0014, M16.

## Objetivo e baseline
Adicionar intervenções causais explícitas e queries em branches. GQL já tem SIMULATE iterativo, WHY UNTIL, HYPOTHESES e AS OF. Preservar stmt sem recursão e limitar prefixos antes de construir AST. AST existente não prova planner/executor completos.

## SCM obrigatório
Do-calculus não é adicionar/remover aresta. Exigir Structural Causal Model versionado: variáveis/domínios, equações estruturais, exógenas/distribuições, DAG causal, evidências, pressupostos, identificação e incerteza. Intervenção substitui equação/corta entradas do alvo, mantendo contexto exógeno. Retornar distribuições observacional e interventional separadas, pressupostos e limitações. Sem SCM suficiente ou identificação, retornar NotIdentified/InsufficientModel; jamais inferir causalidade de correlação, ordem temporal ou adjacency.

## GQL ilustrativo
INTERVENE DO(...), IN BRANCH <id>, BELIEVED BY <agent>, STATUS, BELIEF, UNCERTAINTY, SURPRISE e CURIOSITY(k). Sintaxe final depende de auditoria de Pest, Rule enum, AST lowering, planner, backend, executor, auth e budgets. Prefix clauses iterativas com limite inicial proposto 32; sem parse recursivo ilimitado.

## Segurança
Simulação read-only/sandbox; branch ID não é credencial; enforce tenant, snapshot LSN, capability e traversal budgets. Curiosity não revela perspectiva privada. DATA_ONLY não invoca tools nem muta.

## Aceitação
Parser round-trip e backward compatibility; 5.000 prefixos recusados sem stack overflow; SCM confounder separa observação/intervenção; ausência de SCM retorna NotIdentified; branch snapshot; tenant isolation; replay determinístico; query cost limitado; testes ponta a ponta planner/executor.