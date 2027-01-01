# SPEC-0096 — Subjective Logic, Agent Perspectives & Truth-Maintenance Records

**Design status:** Approved for publication · **Implementation status:** NOT IMPLEMENTED (no code or test claim).

> Esta SPEC define contratos e requisitos. O HeraclitusDB permanece uma base de memória e auditoria: agentes externos fazem raciocínio, geração, escolha de ações e uso de ferramentas. O banco persiste registros, proveniência, versões e resultados; não é um agente autônomo.

**Priority:** P0 · **Targets:** core, index-graph, activation. **Depends:** SPEC-0014, SPEC-0095, RFC-004/M12.

## Baseline a reutilizar
TemporalGraph já possui EdgeVersion, confidence, source, provenance, polarity (+1/-1), valid_from_lsn e agregação log-odds. GraphIndex já indexa Episode.parents e oferece WHY/provenance. ActivationStore já implementa ativação ACT-R-inspired. A implementação deve compor com essas estruturas, não duplicá-las nem reinterpretar APIs existentes. Confirmar cada símbolo no código antes de tratá-lo como contrato estável.

## Registro de opinião
Formato de dados candidato: Opinion { belief, disbelief, uncertainty, base_rate }. Validar finitude e intervalo [0,1]; exigir b+d+u=1 dentro de tolerância documentada; normalizar -0 e rejeitar NaN/Inf antes de hashing. Probabilidade projetada P=b+a*u pode ser calculada pelo agente/SDK consumidor; o servidor persiste os componentes e valida invariantes, mas não funde opiniões nem infere crenças por conta própria.

Separar explicitamente: confiança/calibração da fonte, evidência observada, opinião declarada pelo agente e avaliação de policy. Não colapsar essas dimensões em um único score.

## Perspectivas (Theory of Mind como dado, não como cognição do banco)
PerspectiveKey candidato = (tenant, scope, claim/entity, agent_id ou GlobalConsensus). Manter declarações divergentes simultaneamente; uma opinião privada não sobrescreve consenso. O banco fornece consultas de comparação e proveniência; não simula estados mentais nem presume acesso à perspectiva privada de outro agente.

## Grafo de justificativas e manutenção
Nós candidatos: Claim, Evidence, Source, Agent, Derivation, Policy, Decision. Arestas: supports, refutes, derived_from, asserted_by, governed_by, contradicts, supersedes, expires_with. Cada derivação registra antecedentes, regra/versão, escopo e tempo. Índices forward/reverse determinísticos.

Retração é novo evento append-only, nunca mutação de Episode/Fact. Ao receber retração, o banco registra a invalidação e identifica dependências afetadas; não decide autonomamente se a conclusão continua verdadeira. O agente/serviço responsável reavalia as justificativas e registra novo estado/derivação. Expor estados como Valid, Contested, NeedsReevaluation, Retracted ou Unknown apenas quando sustentados pelos eventos registrados. Projeções são reconstruíveis do log. Percursos limitados por max_hops/max_nodes e ordenação determinística; ciclos devem ser rejeitados até existir semântica formal documentada.

## Testes e aceitação
Reference vectors para validação numérica; property tests; conflito dogmático; fontes correlacionadas; desacordo multiagente; diamond DAG com suporte alternativo; cascata de invalidação; ciclos; fanout limitado; replay/state_hash determinístico; isolamento tenant; ausência de fusão/inferência autônoma no servidor; regressão de ranking.
