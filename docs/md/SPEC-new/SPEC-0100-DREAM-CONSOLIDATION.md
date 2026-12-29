# SPEC-0100 — Engine Decoupling & Cognitive MCP/Gateway Surface

**Status:** Draft / Proposed · **Priority:** P0 enabler · **Targets:** server, sentinel, agent, agent-gateway. **Depends:** SPEC-0074/0075/0076/0083/0084/0092 and SPEC-0095–0099.

## Objetivo
Criar seams internos sustentáveis e expor serviços cognitivos somente pelas fronteiras existentes de identidade, policy e autorização. Refatoração incremental orientada por vertical slice; não big-bang.

## Decomposição
engine.rs é composition root grande. Inventariar campos, métodos, visibilidade, locks, append/transaction e seams de teste. Extrair um módulo coeso por vez, mantendo assinaturas públicas e lock order. Candidatos: storage/log, query, graph/projection, epistemic workspace/TMS, consolidation scheduler. Não mover código apenas para reduzir tamanho. Aplicar mesma estratégia ao Sentinel lib.rs.

Definir CommitSecurityGate apenas após mapear abstrações existentes de policy/approval; não criar segundo motor. Passos especulativos podem evitar correlação pesada, mas toda promoção e ativação Playbook passam pelo gate canônico fail-closed.

## MCP/Gateway
Reutilizar alfabeto MCP SPEC-0083, auth barrier SPEC-0084, privacy/redaction e envelope SPEC-0076. heraclitus-agent/src/mcp.rs captura/normaliza exchanges; não é automaticamente servidor de comandos cognitivos. Tools candidatas: workspace create/fork/inspect/abort; belief explain/evidence/contradictions/retraction impact; simulate/curiosity read; promotion prepare/commit/status. Capabilities distintas para read/write/retract/commit; branch ID não autentica.

## DATA_ONLY e privacidade
Aplicar SPEC-0092 ReaderPayload authority=DATA_ONLY. Documento não adquire autoridade system/policy/tool. Provar zero side effect em mutações negadas. Redact antes de persistir; bearer tokens nunca entram em workspace/log.

## Contratos e testes
Seguir envelope domain+integrity e erros estáveis do gateway. Expor tenant/actor/branch/snapshot LSN/policy/proof availability conforme autorização. Testar extração behavior-preserving, locks/concurrency, API/MCP E2E, least privilege, DATA_ONLY upstream_delta=0, redaction, tenant crossover e Engine API inalterada.