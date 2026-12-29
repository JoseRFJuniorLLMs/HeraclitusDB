# SPEC-0101 — Agent Implementation, Integration & Release Plan

**Status:** PROPOSED · **Priority:** P0/P1 · **Parent:** 0095–0100.

## Regras para agentes
1. Ler README, Cargo workspace, STATUS, roadmap, SPECs e código real antes de editar.
2. Verificar implementação real; não confiar apenas em docs/AST.
3. Mudanças HRKL/wire/API pública exigem ADR e compatibilidade.
4. Não refatorar monólitos como pré-condição; extrair módulos em PRs pequenos motivados por vertical slice.
5. Dependências novas exigem justificativa de manutenção/licença/segurança/build.
6. Não introduzir unsafe, lock-free/EBR, GPU ou async sem necessidade comprovada.
7. Não alegar testes/build executados sem comando e resultado real.
8. PR pequeno, reversível, testável e ligado a critérios da SPEC.
9. Sem secrets ou dados sensíveis em fixtures.
10. STATUS só muda com evidência: DESIGNED, IMPLEMENTED, TESTED, QUALIFIED, EXTERNALLY ATTESTED.

## Fases e gates
| Fase | SPEC | Gate |
|---|---|---|
| 0 | 0095 | inventário de interfaces + ADRs |
| 1 | 0098 | golden fixtures HRKL intactas |
| 2 | 0096 | tenant/crash/idempotency tests |
| 3 | 0097 | replay/retraction/property tests |
| 4 | 0099 | parser-to-executor/security tests |
| 5 | 0100 | sandbox/evaluation/promotion gates |
| 6 | release | CI, benchmarks, migration, rollback |

## Vertical slice obrigatório
Criar workspace -> inserir Claim/Evidence temporários -> WHY/inspect -> prepare -> autorizar/append HRKL -> receipt -> restart/rebuild -> consultar provenance -> retrair Evidence via novo evento -> TMS atualiza sem apagar história. Não começar Dream antes deste fluxo.

## Verificações
Executar conforme suportado: cargo fmt --all -- --check; cargo check --workspace --all-targets; cargo test --workspace; cargo clippy --workspace --all-targets -- -D warnings; fixtures HRKL; property tests; fault injection; parser fuzzing; Criterion benchmarks. Registrar toolchain, ambiente e resultados. Se baseline falhar, documentar e separar do delta; não mascarar falha.

## Benchmarks
Medir baseline e depois: p50/p95/p99 create/fork/apply/inspect/score/prepare/commit; RAM/workspace; throughput append; TMS fanout/depth; replay/rebuild; query cardinality; Dream CPU/IO; impacto ingestão. Publicar hardware, OS, Rust flags, dataset. Metas quantitativas definidas após baseline, não inventadas.

## Segurança/fault injection
Crash antes/depois de append e antes de projeção; timeout commit unknown; duplicate request; stale base; quota exhaustion; tenant crossover; policy change; auth revocation; job cancel. Authorization/policy unavailable/evidence required missing => deny. Preservar UNKNOWN quando estado indeterminado.

## Definition of Done por PR
SPEC/critério linkado; diff focado; testes sucesso/erro/concurrency/recovery; docs atualizadas; fixtures antigas intactas; comandos e resultados reportados; threat model atualizado; revisão humana para crypto/auth/persistence.

## Release gate
Crates afetados compilam/testam; CI passa ou baseline aprovado; migração/rollback documentados; HRKL compatibility comprovada; security review; benchmarks; STATUS/README distinguem proposta de capacidade; release notes; SemVer definida após compatibilidade.

## Rollback
Feature flags para escrita epistêmica e Dream. Desativar novas escritas não impede leitura de registros existentes. Rollback binário deve continuar lendo o log; caso contrário, não lançar.

## Entregáveis
Crates/módulos, APIs Rust, GQL/MCP docs, fixtures, testes, benchmarks, security report, migration/rollback guide, STATUS e changelog.