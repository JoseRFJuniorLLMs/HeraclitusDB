# SPEC-0100 — Dream Daemon, Consolidation & Anti-Playbooks

**Status:** PROPOSED · **Priority:** P1 · **Depends:** 0096–0098.

## Objetivo
Gerar candidatos a Claims, regras e procedimentos reutilizáveis a partir de episódios, sem confundir clustering de embeddings com síntese validada de skills. Estender distill existente por interfaces; não alterar sua semântica silenciosamente.

## Pipeline
Episodes -> clusters/patterns -> candidate claims/procedures -> sandbox evaluation -> adversarial/regression tests -> policy review -> human approval when required -> promotion protocol.

## Candidate Skill
candidate_id/version, scope, preconditions, typed inputs/outputs, DSL declarativa restrita, expected effects, evidence/derivation refs, incerteza, testes/resultados, risco, expiry/review, policy/engine version. Não executar código arbitrário gerado por LLM. Executor futuro deve ser sandbox sem credenciais/rede/HRKL, salvo capability explícita.

## Anti-Playbooks
Registrar contexto/escopo, condição de disparo, falha e evidência, risco observado, alternativa segura, expiração/revisão e exceções. Uma falha isolada não vira regra universal. Exigir evidências independentes ou revisão conforme policy; evitar overfitting.

## Scheduler
Opt-in e desligado por padrão; pausável; limites CPU/RAM/IO; janela e backpressure; checkpoints, timeout, cancelamento, retry limitado e idempotency key. Não competir com ingestão crítica.

## Avaliação
Holdout temporal, baseline, métricas adequadas (precision/recall etc.), falso positivo, generalização, regressão, adversarial tests e provenance completeness. Scores de evaluator versions diferentes não comparáveis sem calibração.

## Promoção
Nenhum candidato vira regra ativa automaticamente. Exigir evidências, testes, política, revisão humana por classe de risco e promoção via workspace/ledger. Rollback lógico via supersession/retraction, nunca apagando histórico.

## Segurança/testes
Episódios e LLM são untrusted; prompt injection não ganha autoridade; skills não herdam secrets/tools. Testar poisoning, correlação de fontes, overfitting, cancelamento, crash/restart, quotas, expiração, revisão e rollback.

## Aceite
Dream desligado por padrão; nenhum candidato executa sem aprovação/sandbox; resultados reproduzíveis; Anti-Playbooks escopados e expirados; melhoria demonstrada contra baseline sem regressão inaceitável.