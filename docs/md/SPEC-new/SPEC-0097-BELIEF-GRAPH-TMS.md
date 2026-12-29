# SPEC-0097 — BeliefGraph & Truth Maintenance System

**Status:** PROPOSED · **Priority:** P0 · **Parent:** 0095.

## Objetivo
Representar crenças como avaliações contextuais e manter conclusões derivadas revisáveis. Detectar contradições, rastrear dependências e propagar retrações sem apagar história.

## Tipos
Claim, Evidence, Source, BeliefAssessment, Derivation, Contradiction, Retraction, PolicyDecision. Não usar booleano is_true como semântica central. Estados possíveis: Candidate, Supported, Contested, AcceptedUnderPolicy, RejectedUnderPolicy, Retracted, Expired, Unknown.

## Subjective Logic (se adotada)
Opinion (belief, disbelief, uncertainty, base_rate): todos finitos em [0,1]; b+d+u=1 dentro de tolerância; base_rate em [0,1]. Rejeitar NaN/Inf e normalizar -0 antes de canonical encoding. Documentar variante matemática, pressupostos de independência, fontes correlacionadas, discounting, conflito e opiniões dogmáticas. Proibida média simples como fusão genérica. Se premissas falharem, retornar conflito/indeterminado. Separar confiabilidade da fonte, evidência e opinião do agente.

## Grafo
Nós Claim/Evidence/Source/Derivation/Agent/Policy/Decision. Arestas tipadas supports, refutes, derived_from, asserted_by, governed_by, contradicts, supersedes, expires_with. Arestas escopadas temporalmente e com proveniência. Isolamento tenant. Ciclos só se semântica fixpoint for formalizada; senão rejeitar ciclos de derivação.

## TMS
Guardar premissas por derivação, dependências reversas, justificativas alternativas e estado. Ao retrair premissa: append Retraction/Correction event; localizar derivations dependentes; invalidar somente conclusões sem justificativa suficiente; avaliar alternativas; propagar até ponto fixo; gerar relatório de impacto. Nunca mutar evento original.

## Determinismo
Ordenação determinística, limites de fan-out/cascata, checkpoints reconstruíveis. Mesmo log + versão de regra + policy gera mesmo estado lógico. Não alegar lock-free/EBR sem implementação e benchmark.

## Eventos
Tipos conceituais ClaimAsserted, EvidenceLinked, BeliefAssessed, DerivationRecorded, ContradictionDetected, ClaimRetracted, PolicyDecisionRecorded. Adaptar ao mecanismo real; não inserir variantes no meio de enums serializados. Usar extensão versionada/namespace ou Custom versionado quando suportado.

## Consultas
WHY claim; evidências a favor/contra; fontes/dependências; impacto de retração; contradições; estado histórico por LSN/HLC/valid-time; policy e engine version da decisão.

## Aceite
Retração não altera história; decisões explicáveis; contradições visíveis; replay determinístico; matemática validada por testes de referência; custo de propagação medido.