# SPEC-0101 — Agent Implementation, Integration & Release Protocol

**Design status:** Approved for publication · **Implementation status:** NOT IMPLEMENTED · **Priority:** P0/P1 · **Parent:** SPEC-0095–0100.

> O banco persiste e audita dados epistêmicos; raciocínio, geração, execução de ferramentas e aprendizagem pertencem a agentes/serviços externos.

## 0. Protocolo do agente executor
Antes de editar:
1. Ler README, Cargo.toml, AGENTS.md, CLAUDE.md, docs/md/PLANO-SPECS.md, SPEC-new/STATUS.md, SPECs relacionadas e código real.
2. Se graphify-out/graph.json existir, usar graphify query/path/explain conforme CLAUDE.md; após mudanças de código, graphify update .
3. Verificar árvore atual, branches, commits e arquivos existentes. Não sobrescrever SPEC numerada nem criar duplicatas; este roadmap usa SPEC-0095 a 0100 com os títulos e caminhos listados em ROADMAP-EPISTEMIC-MEMORY.md.
4. Auditar cada alegação no código e classificar: PRESENTE, PARCIAL, AUSENTE, PROPOSTA, NÃO QUALIFICADO.
5. Criar ADR para qualquer mudança de formato, wire/API pública, criptografia, policy ou migração.

## 1. Invariantes invioláveis
- EventKind: não inserir variantes no meio; preservar discriminantes. Usar Custom namespaced/versionado para v1.
- HRKL v6: CanonicalRecordCodecV1 + CanonicalSink são a única implementação de bytes/hash canônicos. Preservar golden vectors e layout legado.
- Metadata: usar exatamente __heraclitus_ (dois underscores); não usar pseudo-campos reservados _agent, _kind, _agent_ev.
- GQL Pest: sem recursão direta ilimitada; prefix clauses iterativas e limite antes do AST.
- Distill: manter cluster_com(..., false) como oráculo, equivalência do índice, single-flight e rate limits.
- PlaybookIr: conteúdo declarativo; Draft não executa; nunca arbitrary shell/código LLM.
- Auth: usar SPEC-0083 alphabet, SPEC-0084 auth barrier, SPEC-0092 DATA_ONLY, privacy/redaction e Sentinel; não criar bypass/segundo policy engine.
- Determinismo: BTreeMap/BTreeSet quando hash/replay dependem de ordem; floats finitos e canonicalizados.
- Não adicionar EBR, lock-free, unsafe, GPU, async ou dependências sem justificação medida.
- Nunca afirmar teste, benchmark ou build sem executar e registar comando, ambiente e resultado. Não descrever o banco como agente cognitivo, executor de ferramentas ou motor autônomo de inferência.

## 2. Fases e gates
| Fase | SPEC | Entrega | Gate obrigatório |
|---|---|---|---|
| 0 | baseline + 0100 | inventário, ADRs, seams mínimos | APIs/locks/append/auth mapeados; testes baseline |
| 1 | 0095 | workspace volatile, overlay, quotas | sibling/tenant isolation, crash, quotas, idempotency |
| 2 | 0096 | opinion, perspectives, TMS | math vectors, contradiction, alternative support, replay |
| 3 | vertical slice | create→assert→WHY→prepare→commit→receipt→restart→retract | HRKL golden intact, CommitUnknown recovery |
| 4 | 0097 | SCM + GQL | valid SCM intervention, NotIdentified, parser fuzz/stack safety |
| 5 | 0098 | Dream candidates + AntiPlaybooks | oracle equivalence, Draft-only, approval, GC reconstruction |
| 6 | 0099 | manifold generation/migration | old/new recall, bridge error bounds, rollback |
| 7 | release | hardening and docs | CI, security review, benchmarks, migration/rollback |

## 3. Vertical slice obrigatório
Criar workspace -> adicionar Claim/Evidence voláteis -> WHY/inspect -> preparar promoção -> autorizar no gate canônico -> append HRKL -> receipt -> restart/rebuild -> consultar proveniência -> retrair evidência com novo evento -> TMS atualiza projeção sem apagar histórico. Não iniciar Dream/auto-learning antes deste fluxo.

## 4. Segurança e falhas
Testar crash antes/depois append e antes da projeção; timeout após commit; retry duplicado; stale base; quota exhaustion; tenant crossover; policy update/revocation; DATA_ONLY mutation; redaction/token leakage; job cancellation. Se autorização/policy/evidência obrigatória indisponível, negar. Se resultado não puder ser conhecido, preservar UNKNOWN/CommitUnknown.

## 5. Testes e comandos
Conforme workspace e toolchain atuais:
- cargo fmt --all -- --check
- cargo check --workspace --all-targets
- cargo test --workspace
- cargo clippy --workspace --all-targets -- -D warnings
- golden HRKL v6 e round-trip/corruption
- property tests, fault injection, parser fuzzing, concurrency e tenant isolation
- benchmarks Criterion/medição existente.
Registrar versões Rust, OS, hardware, dataset, flags e resultados. Se baseline falhar, documentar separadamente; não mascarar falhas.

## 6. Benchmarks
Medir baseline e delta: p50/p95/p99 workspace create/fork/apply/inspect/score/prepare/commit; RAM por branch; throughput append; TMS fanout/depth/retraction; replay/rebuild; query cardinality; Dream CPU/RAM/IO; impacto no ingestion. Definir metas após baseline, não inventar números.

## 7. STATUS e release
A aprovação desta documentação não altera o estado do código. Usar estados claros: DESIGNED, IMPLEMENTED, TESTED, QUALIFIED, EXTERNALLY_ATTESTED. Não confundir teste local com qualificação externa. Atualizar STATUS.md somente com caminho de código, teste, comando e resultado verificáveis.

Definition of Done: diff focado; critérios SPEC vinculados; testes positivos/negativos/concurrency/recovery; fixtures antigas intactas; threat model; docs; revisão humana de crypto/auth/persistence. Feature flags para novas escritas e Dream. Rollback binário só é aceitável se continuar lendo logs já gravados.

## 8. Regras de entrega
Commits pequenos e reversíveis, PR por marco, sem alterar git config global. Seguir AGENTS.md para identidade de commit. Não fazer merge automaticamente. Entregáveis: crates/módulos, APIs, GQL/MCP, fixtures, testes, benchmarks, security report, migration/rollback guide, STATUS e release notes.