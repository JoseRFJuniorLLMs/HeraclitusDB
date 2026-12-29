# SPEC-0096 — Subjective Logic, Theory of Mind & Truth Maintenance

**Status:** Draft / Proposed · **Priority:** P0 · **Targets:** core, index-graph, activation. **Depends:** SPEC-0014, SPEC-0095, RFC-004/M12.

## Baseline
TemporalGraph já possui EdgeVersion, confidence, source, provenance, polarity (+1/-1), valid_from_lsn e agregação log-odds. GraphIndex já indexa Episode.parents e oferece WHY/provenance. ActivationStore já implementa ACT-R-inspired activation. Compor com isso; não duplicar nem reinterpretar APIs existentes.

## Opinião subjetiva
Tipo candidato Opinion { belief, disbelief, uncertainty, base_rate }. Validar finitude e [0,1]; b+d+u=1 dentro de tolerância documentada; normalizar -0 e rejeitar NaN/Inf antes de hashing. Probabilidade projetada P=b+a*u. Separar confiança/calibração da fonte, evidência e opinião do agente.

Operadores: fuse_independent, discount_by_trust, conflict_mass. Fusão verifica independência, correlação de fontes e base rates compatíveis. Nunca fazer média simples de opiniões dogmáticas contraditórias. Se pressupostos falharem, preservar Contested/Unknown ou retornar erro tipado. Documentar matemática e reference vectors.

## Teoria da Mente
PerspectiveKey = (scope, claim/entity), com GlobalConsensus e Agent(agent_id). Manter crenças divergentes simultaneamente; opinião privada não sobrescreve consenso. Tenant/namespace em todas as chaves. Explicar autor, evidência, policy e tempo.

## Grafo e TMS
Nós Claim, Evidence, Source, Agent, Derivation, Policy, Decision. Arestas supports, refutes, derived_from, asserted_by, governed_by, contradicts, supersedes, expires_with. Derivação registra antecedentes, regra/versão, escopo e tempo. Índices forward/reverse determinísticos.

Retração é novo evento append-only, nunca mutação de Episode/Fact. Percorrer dependentes em ordem determinística sob max_hops/max_nodes; detectar ciclos; recalcular cada conclusão usando todas as justificativas ainda válidas. Suporte alternativo independente mantém conclusão; sem suporte, projeção vira Retracted/Unknown. Projeção reconstruível do log. Expor status parcial quando limites forem atingidos. Rejeitar ciclos até formalizar semântica de ponto fixo.

## ACT-R
Curiosity opcional = activation + alpha*uncertainty + beta*conflict_mass, feature-flagged e benchmarked antes de default.

## Testes
Reference vectors; property tests; conflito dogmático; fontes correlacionadas; desacordo multiagente; diamond DAG com suporte alternativo; cascata de retração; ciclos; fanout limitado; replay/state_hash determinístico; isolamento tenant; regressão de ranking.