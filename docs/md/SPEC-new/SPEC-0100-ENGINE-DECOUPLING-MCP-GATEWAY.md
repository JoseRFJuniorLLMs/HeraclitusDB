# SPEC-0100 — Engine Decoupling & MCP/Gateway Contracts

**Design status:** Approved for publication · **Implementation status:** NOT IMPLEMENTED (no code or test claim).

> Esta SPEC define contratos e requisitos. O HeraclitusDB persiste e audita dados epistêmicos; raciocínio, geração, execução de ferramentas e aprendizagem pertencem a agentes/serviços externos. O banco não é runtime autônomo de agentes.

**Priority:** P0 enabler · **Targets:** server, sentinel, agent, agent-gateway. **Depends:** SPEC-0074/0075/0076/0083/0084/0092 and SPEC-0095–0099.

## Objetivo
Criar seams internos sustentáveis e contratos de integração para que agentes externos acessem memória epistêmica sob as fronteiras existentes de identidade, policy e autorização. Refatoração incremental orientada por vertical slice; não big-bang.

## Decomposição
engine.rs é composition root grande. Inventariar campos, métodos, visibilidade, locks, append/transaction e seams de teste. Extrair um módulo coeso por vez, mantendo assinaturas públicas e lock order. Candidatos: storage/log, query, graph/projection, epistemic records/workspace, consolidation adapters. Não mover código apenas para reduzir tamanho. Aplicar mesma estratégia ao Sentinel lib.rs.

Definir CommitSecurityGate apenas após mapear abstrações existentes de policy/approval; não criar segundo motor. Toda promoção e ativação de conteúdo declarativo passam pelo gate canônico fail-closed.

## MCP/Gateway
Reutilizar alfabeto MCP SPEC-0083, auth barrier SPEC-0084, privacy/redaction e envelope SPEC-0076. `heraclitus-agent/src/mcp.rs` captura/normaliza exchanges; isso não prova que exista servidor de comandos cognitivos. Tools candidatas são contratos de acesso a dados: workspace create/fork/inspect/abort; belief records/evidence/contradictions/retraction impact; SCM retrieve; promotion prepare/commit/status. Capabilities distintas para read/write/retract/commit; branch ID não autentica. Execução de ferramentas e raciocínio continuam no agente externo.

## DATA_ONLY e privacidade
Aplicar SPEC-0092 ReaderPayload authority=DATA_ONLY. Documento não adquire autoridade system/policy/tool. Provar zero side effect em mutações negadas. Redact antes de persistir; bearer tokens nunca entram em workspace/log.

## Contratos e testes
Seguir envelope domain+integrity e erros estáveis do gateway. Expor tenant/actor/branch/snapshot LSN/policy/proof availability conforme autorização. Testar extração behavior-preserving, locks/concurrency, API/MCP E2E, least privilege, DATA_ONLY upstream_delta=0, redaction, tenant crossover e Engine API inalterada.
