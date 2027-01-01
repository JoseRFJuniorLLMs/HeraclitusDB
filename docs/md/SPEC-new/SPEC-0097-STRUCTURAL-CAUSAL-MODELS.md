# SPEC-0097 — Structural Causal Models: Storage & GQL Retrieval Contract

**Design status:** Approved for publication · **Implementation status:** NOT IMPLEMENTED (no code or test claim).

> Esta SPEC define contratos e requisitos. O HeraclitusDB permanece uma base de memória e auditoria: agentes externos fazem raciocínio, geração, escolha de ações e uso de ferramentas. O banco persiste registros, proveniência, versões e resultados; não é um agente autônomo.

**Priority:** P1 · **Targets:** query, index-graph, server. **Depends:** SPEC-0095/0096, SPEC-0014, M16.

## Objetivo e fronteira
Permitir armazenar e consultar modelos causais explicitamente declarados por agentes externos, bem como registrar intervenções e resultados com proveniência. O HeraclitusDB não infere causalidade a partir de correlação nem executa por padrão o raciocínio causal/do-calculus. A intervenção é calculada por componente externo autorizado; o banco persiste modelo, pedido, pressupostos e resultado.

GQL já possui elementos como SIMULATE iterativo, WHY UNTIL, HYPOTHESES e AS OF segundo o baseline do projeto; confirmar parser→AST→planner→executor antes de declarar suporte completo.

## SCM versionado
Registro SCM deve incluir: model_id/version, variáveis/domínios, equações estruturais, variáveis exógenas/distribuições, DAG causal declarado, evidências, pressupostos, identificação alegada, incerteza, autor, tenant, timestamp/LSN e hash do modelo. Arestas de grafo comuns não são prova de causalidade.

## Registro de intervenção
Um InterventionRecord deve referenciar o hash/versão exatos do SCM, variável/intervenção, população/escopo, pressupostos, método/versão do executor externo, distribuição observacional e interventional quando fornecidas, incerteza, resultado, limitações e identidade do agente executor. Resultado sem modelo ou pressupostos suficientes deve ser marcado NotIdentified/InsufficientModel pelo executor; o banco armazena esse estado sem convertê-lo em conclusão factual.

## GQL ilustrativo
Consultas candidatas para recuperar SCMs e registros: `MATCH ... WHERE model_id = ...`, `AS OF LSN ...`, `WHY ...`. Uma sintaxe `INTERVENE DO(...)` é apenas proposta para um adaptador externo; não declarar como gramática GQL nativa até existir SPEC/ADR, parser, AST, planner, executor, autorização e testes.

## Segurança e aceitação
Leitura read-only por padrão; branch ID não é credencial; aplicar tenant, snapshot LSN, capability e traversal budgets. DATA_ONLY não invoca tools nem muta. Testar round-trip de SCM versionado, proveniência de resultados, isolamento tenant, rejeição de modelo malformado, resultado NotIdentified, replay determinístico e ausência de inferência/execução causal autônoma no servidor.
