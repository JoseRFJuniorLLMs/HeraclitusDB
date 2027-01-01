# SPEC-0098 — Dream Candidates, Procedural Records & Negative Memory

**Design status:** Approved for publication · **Implementation status:** NOT IMPLEMENTED (no code or test claim).

> Esta SPEC define contratos e requisitos. O HeraclitusDB permanece uma base de memória e auditoria: agentes externos fazem raciocínio, geração, escolha de ações e uso de ferramentas. O banco persiste registros, proveniência, versões e resultados; não é um agente autônomo.

**Priority:** P1 · **Targets:** distill, content, sentinel, log, tier. **Depends:** SPEC-0095–0097, SPEC-0048, SPEC-0050, SPEC-0071 §9.2.

## Objetivo
Definir formatos e ciclo de vida auditável para candidatos procedurais e memória negativa produzidos por agentes ou serviços externos. Clustering episódico não equivale a aprender skills. O banco persiste candidatos, evidências, avaliações e aprovações; não executa ciclo autônomo de sonho, não treina modelos e não aprende políticas por conta própria.

Preservar Distiller single-flight/rate-limit e o oráculo exaustivo `cluster_com(..., false)`; qualquer mudança exige prova de equivalência.

## Pipeline externo e registros
A) Episódico→semântico: reutilizar ProductMetric/HypCentroidAccumulator, proveniência e opinião; não mudar semântica do cluster silenciosamente. B) Semântico→procedural: serviço externo pode detectar trajetórias Observation→Action→Observation e submeter ProceduralCandidate baseado em PlaybookIr existente. C) Falhas sustentadas/retratadas podem originar candidatos AntiPlaybook com escopo limitado.

## Surpresa
Sinal de prediction error versionado, com proveniência e calibração. Não confiar cegamente em `__heraclitus_surprise`: validar produtor, faixa, versão e policy. Metadados internos usam exatamente `__heraclitus_`; não criar variantes com um underscore. `max_surprise_q16` em zone-map é otimização opcional, sidecar reconstruível, sem mudar blocos HRKL v6; skip-scan deve preservar correção.

## Candidate / Playbook
Incluir schema/version, escopo, precondições, inputs/outputs tipados, passos declarativos, efeitos esperados, telemetria, evidências/derivações, incerteza, relatório de avaliação, risco, expiry/review e policy version. Estado inicial Draft/Proposed. Reutilizar PlaybookIr/ContentState, sem segunda linguagem sem ADR. Draft é dado declarativo e jamais executável.

## AntiPlaybook
Trigger/precondições, padrão de ação falha, evidência, severidade, confiança/incerteza, alternativa segura, exceções, expiry e revisor. Uma falha não vira proibição universal. Sentinel só alerta/bloqueia por policy aprovada e gate normal; não converter automaticamente um AntiPlaybook em regra de bloqueio.

## Avaliação e promoção
Holdout temporal, baseline, precision/recall, custo de falso positivo, testes adversariais e generalização são calculados pelo pipeline externo e registrados com versão. Dream/Distillation é opt-in, externo, cancelável e limitado por CPU/RAM/IO; o banco não inicia scheduler autônomo. Nenhum código/shell arbitrário e nenhuma autoativação. Promoção requer policy, assinatura/aprovação conforme risco, Sentinel gate e SPEC-0095. Retração/supersession append-only.

## GC e testes
Preservar proveniência necessária antes de cold demotion, sem pin eterno de episódios. Testar oracle equivalence, determinismo, Draft-only, approval gate, poisoning/injection, holdout, AntiPlaybook scope/expiry, GC reconstruction, cancel/restart e ausência de execução arbitrária/autônoma.
