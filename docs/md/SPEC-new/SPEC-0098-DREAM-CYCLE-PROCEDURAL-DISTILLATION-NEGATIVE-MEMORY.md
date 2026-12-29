# SPEC-0098 — Dream Cycle, Procedural Distillation & Negative Memory

**Status:** Draft / Proposed · **Priority:** P1 · **Targets:** distill, content, sentinel, log, tier. **Depends:** SPEC-0095–0097, SPEC-0048, SPEC-0050, SPEC-0071 §9.2.

## Objetivo
Evoluir clustering episódico para candidatos procedurais avaliados e memória negativa escopada. Clustering não equivale a aprender skills. Preservar Distiller single-flight/rate-limit e o oráculo exaustivo cluster_com(..., false).

## Pipeline
A) Episódico→semântico: reutilizar ProductMetric/HypCentroidAccumulator, proveniência e opinião; não mudar semântica do cluster silenciosamente. B) Semântico→procedural: detectar trajetórias causais repetidas Observation→Action→Observation e produzir ProceduralCandidate usando PlaybookIr existente. C) Falhas sustentadas/retratadas geram candidatos AntiPlaybook.

## Surpresa
Sinal de prediction error versionado, com proveniência e calibração. Não confiar cegamente em __heraclitus_surprise: validar produtor, faixa, versão e policy. max_surprise_q16 em zone-map é otimização opcional, sidecar reconstruível, sem mudar blocos HRKL v6; skip-scan preserva correção.

## Candidate / Playbook
Incluir schema/version, escopo, precondições, inputs/outputs tipados, passos declarativos, efeitos esperados, telemetria, evidências/derivações, incerteza, relatório de avaliação, risco, expiry/review e policy version. Estado inicial Draft/Proposed. Reutilizar PlaybookIr/ContentState, sem segunda linguagem sem ADR.

## AntiPlaybook
Trigger/precondições, padrão de ação falha, evidência, severidade, confiança/incerteza, alternativa segura, exceções, expiry e revisor. Uma falha não vira proibição universal. Sentinel só alerta/bloqueia por policy aprovada e gate normal.

## Avaliação e promoção
Holdout temporal, baseline, precision/recall, custo de falso positivo, testes adversariais e generalização. Dream opt-in/desligado por padrão, single-flight, cancelável, CPU/RAM/IO-budgeted, checkpointed e rate-limited. Nenhum código/shell arbitrário; nenhuma autoativação. Promoção requer policy, assinatura/aprovação conforme risco, Sentinel gate e SPEC-0095. Retração/supersession append-only.

## GC e testes
Preservar proveniência necessária antes de cold demotion, sem pin eterno de episódios. Testar oracle equivalence, determinismo, Draft-only, approval gate, poisoning/injection, holdout, AntiPlaybook scope/expiry, GC reconstruction, cancel/restart, quotas e ausência de execução arbitrária.