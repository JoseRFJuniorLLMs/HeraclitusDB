# HeraclitusDB — Roadmap de Memória Epistêmica Auditável

**Design status:** Approved for publication · **Implementation status:** NOT IMPLEMENTED unless a specific code path and passing test are linked in project STATUS.
**Package:** SPEC-0095–0101 · **Target:** evolução incremental após a linha de base atual.

## Posicionamento
O HeraclitusDB continua sendo uma base de dados de memória, proveniência e auditoria. A extensão epistêmica acrescenta contratos para persistir hipóteses, opiniões declaradas, perspectivas de agentes, justificativas, modelos causais versionados, resultados de intervenções e candidatos procedurais.

**O banco não é o agente.** Raciocínio, geração, inferência probabilística, escolha de ações, execução de ferramentas, treinamento e ciclo de aprendizagem pertencem aos agentes/serviços externos. O HeraclitusDB registra entradas, resultados, versões, relações e trilhas de auditoria de forma consultável e reconstruível.

## Documentos normativos
| Documento | Escopo | Prioridade |
|---|---|---|
| [SPEC-0095](SPEC-0095-EPISTEMIC-WORKSPACE.md) | Workspaces voláteis e branches especulativos | P0 |
| [SPEC-0096](SPEC-0096-SUBJECTIVE-LOGIC-TMS.md) | Registro de opiniões, perspectivas e justificativas | P0 |
| [SPEC-0097](SPEC-0097-STRUCTURAL-CAUSAL-MODELS.md) | Persistência de SCMs e resultados de intervenção; GQL retrieval | P1 |
| [SPEC-0098](SPEC-0098-DREAM-PROCEDURAL-DISTILLATION.md) | Candidatos procedurais e memória negativa declarativa | P1 |
| [SPEC-0099](SPEC-0099-VERSIONED-MANIFOLD-EMBEDDINGS.md) | Identidade de manifold e migração de embeddings | P2 |
| [SPEC-0100](SPEC-0100-ENGINE-DECOUPLING-MCP-GATEWAY.md) | Desacoplamento incremental e contratos MCP/Gateway | P0 habilitador |
| [SPEC-0101](SPEC-0101-IMPLEMENTATION-RELEASE-PLAN.md) | Protocolo de implementação, testes e release | P0/P1 |

## Invariantes invioláveis
1. **Log forense:** HRKL v6, CanonicalRecordCodecV1, CanonicalSink e golden fixtures permanecem autoridade canônica. Nenhuma SPEC autoriza serializer paralelo ou alteração retrocompatível de bytes.
2. **Append-only:** correções, retrações e novas conclusões são novos registros; nunca reescrever eventos históricos.
3. **Namespace:** metadados internos usam exatamente `__heraclitus_` (dois underscores). `_agent`, `_kind`, `_agent_ev` continuam reservados.
4. **EventKind:** não inserir variantes no meio nem alterar discriminantes; usar Custom namespaced e versionado para eventos v1.
5. **Agência externa:** o banco não raciocina autonomamente, não gera respostas, não chama ferramentas, não treina modelos e não toma decisões.
6. **Proveniência:** cada afirmação/resultado persistido referencia fonte, autor/agente, tenant, tempo/LSN, versão de regra/modelo e evidências disponíveis.
7. **Determinismo:** preservar ordenação/state_hash/replay; floats precisam de política de finitude e canonicalização antes de hashing.
8. **GQL/Pest:** manter parser limitado e iterativo; AST não prova planner/executor. Não declarar sintaxe implementada antes de E2E.
9. **Distiller:** preservar single-flight, rate limits e oráculo exaustivo `cluster_com(..., false)`.
10. **Playbooks:** reutilizar PlaybookIr/ContentState; Draft é declarativo e não executável; aprovação e Sentinel gate obrigatórios.
11. **Segurança:** SPEC-0084 auth barrier, SPEC-0092 DATA_ONLY, privacy/redaction e Sentinel fail-closed são fronteiras obrigatórias.
12. **Honestidade de status:** aprovado para publicação não significa implementado, testado, qualificado ou certificado.

## Baseline e execução
Reutilizar TemporalGraph/EdgeVersion, GraphIndex/WHY/provenance, ActivationStore, Distiller, PlaybookIr e elementos existentes de GQL somente após verificar código, testes e wiring reais. Não duplicar capacidades existentes nem transformar comentários/AST em implementação comprovada.

Ordem: (0) auditoria de baseline e ADRs; (1) contratos de workspace/integração; (2) persistência de opiniões e justificativas; (3) vertical slice com HRKL v6 inalterado; (4) SCM e resultados externos; (5) candidatos procedurais declarativos; (6) manifold versioning; (7) hardening, migração e release.

## Regra de promoção
Hipótese ≠ evidência ≠ opinião ≠ resultado calculado ≠ fato persistido ≠ aceitação de policy. Receipt comprova que um registro foi aceito e sua integridade verificável; não comprova, sozinho, que a proposição é verdadeira no mundo.
