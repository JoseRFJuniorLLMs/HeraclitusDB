//! Rule-based planner v0 + EXPLAIN + executor.
//!
//! Per-field counters are collected at execution time so a later cost-based
//! planner has statistics to feed on (§3.12).

use crate::ast::*;
use crate::backend::{
    materialize_virtual, trace_causes, trace_minimal_chain, EdgeRow, QueryBackend, VirtualBackend,
    QUERY_SCAN_CAP,
};
use crate::fusion::FusionWeights;
use heraclitus_core::{data, Episode, EventKind, HeraclitusError, Lsn};
use heraclitus_index_graph::decision::DecisionPolicy;
use serde_json::{json, Value as Json};

/// LSNs por página ao paginar um posting de atributo com tecto
/// (auditoria 2027-01-01 #3).
const PAGINA_POSTING: usize = 1024;

#[derive(Debug, Clone, PartialEq)]
pub enum Plan {
    ScanFilter {
        var: String,
        label: Option<String>,
        conditions: Vec<(BoolOp, Condition)>,
        valid_at: Option<Tempo>,
        as_of: Option<AsOf>,
        order_by: Option<(OrderKey, bool)>,
        returns: Vec<RetItem>,
        limit: Option<u32>,
    },
    Recall {
        text: String,
        k: u32,
        as_of: Option<AsOf>,
    },
    Nearest {
        vector: Vec<f32>,
        k: u32,
        as_of: Option<AsOf>,
    },
    Provenance {
        id: String,
    },
    GraphMatch {
        from_var: String,
        /// Rótulo do nó de origem (`MATCH (a:Pessoa)-[r]->(b)`). Auditoria
        /// 2026-09-05: era parseado e descartado no lowering — sem campo onde
        /// viver, nenhum passo seguinte o podia recuperar.
        from_label: Option<String>,
        to_var: String,
        /// Rótulo do nó de destino (`->(b:Empresa)`). Ver `from_label`.
        to_label: Option<String>,
        rel_var: String,
        rel_type: Option<String>,
        conditions: Vec<(BoolOp, Condition)>,
        valid_at: Option<Tempo>,
        as_of: Option<AsOf>,
        order_by: Option<(OrderKey, bool)>,
        returns: Vec<RetItem>,
        limit: Option<u32>,
    },
    Neighbors {
        node: String,
        etype: Option<String>,
        as_of: Option<AsOf>,
    },
    Traverse {
        start: String,
        max_depth: u32,
        as_of: Option<AsOf>,
    },
    Fuse {
        text: String,
        vector: Vec<f32>,
        node: String,
        k: u32,
        as_of: Option<AsOf>,
    },
    Resolve {
        key: String,
        as_of: Option<AsOf>,
    },
    Cluster {
        entity: String,
        as_of: Option<AsOf>,
    },
    Hypotheses {
        from: String,
        to: String,
        etype: String,
        as_of: Option<AsOf>,
    },
    Why {
        target: String,
        max_depth: Option<u32>,
        until: Option<String>,
        valid_at: Option<Tempo>,
        as_of: Option<AsOf>,
    },
    History {
        valor: String,
        atributo: String,
        valid_at: Option<Tempo>,
        as_of: Option<AsOf>,
        proof: bool,
    },
    Community {
        node: String,
        leiden: bool,
        as_of: Option<AsOf>,
    },
    Metrics {
        node: String,
        as_of: Option<AsOf>,
    },
    Decide {
        as_of: Option<AsOf>,
    },
    Simulate {
        op: SimulateOp,
        from: String,
        to: String,
        etype: String,
        then: Box<Plan>,
    },
    Adapt {
        as_of: Option<AsOf>,
    },
    Append {
        label: Option<String>,
        props: Vec<(String, Value)>,
    },
}

/// O instante de um `VALID AT`: um dia sem hora são as 00:00 dele.
fn validade(t: &Option<Tempo>, be: &dyn QueryBackend) -> Option<u64> {
    t.map(|t| t.inicio(be.fuso()))
}

/// Audit #4: AS OF TIMESTAMP is NOT an LSN. Resolution happens at
/// execution time through `QueryBackend::lsn_for_timestamp`.
fn resolve_as_of(a: &Option<AsOf>, be: &dyn QueryBackend) -> Result<Option<Lsn>, HeraclitusError> {
    Ok(match a {
        Some(AsOf::Lsn(n)) => Some(*n),
        Some(AsOf::Timestamp(t)) => Some(be.lsn_for_timestamp(t.fim(be.fuso()))?),
        None => None,
    })
}

pub fn plan(stmt: &Stmt) -> Plan {
    match stmt {
        // M9: a relationship pattern lowers to a graph match, not a scan.
        Stmt::Match(m) if m.edge.is_some() => {
            let e = m.edge.as_ref().unwrap();
            Plan::GraphMatch {
                from_var: m.var.clone(),
                // Auditoria 2026-09-05: os rótulos dos DOIS nós do padrão eram
                // parseados (`node_pat` aceita `(a:Pessoa)`) e descartados aqui
                // em silêncio — `MATCH (a:Pessoa)-[r]->(b:Empresa)` devolvia
                // arestas entre nós de QUALQUER kind, e o EXPLAIN nem os
                // imprimia. Agora seguem para o executor, que os recusa
                // explicitamente enquanto a semântica não estiver definida.
                from_label: m.label.clone(),
                to_var: e.to_var.clone(),
                to_label: e.to_label.clone(),
                rel_var: e.rel_var.clone(),
                rel_type: e.rel_type.clone(),
                conditions: m.conditions.clone(),
                valid_at: m.valid_at,
                as_of: m.as_of,
                // Auditoria 2026-09-05: o ORDER BY era parseado e DESCARTADO
                // aqui, mas o LIMIT continuava a aplicar-se — a query devolvia
                // as N linhas erradas, sem erro. Agora segue para o executor.
                order_by: m.order_by.clone(),
                returns: m.returns.clone(),
                limit: m.limit,
            }
        }
        Stmt::Match(m) => Plan::ScanFilter {
            var: m.var.clone(),
            label: m.label.clone(),
            conditions: m.conditions.clone(),
            valid_at: m.valid_at,
            as_of: m.as_of,
            order_by: m.order_by.clone(),
            returns: m.returns.clone(),
            limit: m.limit,
        },
        Stmt::Recall { text, k, as_of } => Plan::Recall {
            text: text.clone(),
            k: *k,
            as_of: *as_of,
        },
        Stmt::Nearest { vector, k, as_of } => Plan::Nearest {
            vector: vector.clone(),
            k: *k,
            as_of: *as_of,
        },
        Stmt::Provenance { id } => Plan::Provenance { id: id.clone() },
        Stmt::Neighbors { node, etype, as_of } => Plan::Neighbors {
            node: node.clone(),
            etype: etype.clone(),
            as_of: *as_of,
        },
        Stmt::Traverse {
            start,
            max_depth,
            as_of,
        } => Plan::Traverse {
            start: start.clone(),
            max_depth: *max_depth,
            as_of: *as_of,
        },
        Stmt::Fuse {
            text,
            vector,
            node,
            k,
            as_of,
        } => Plan::Fuse {
            text: text.clone(),
            vector: vector.clone(),
            node: node.clone(),
            k: *k,
            as_of: *as_of,
        },
        Stmt::Resolve { key, as_of } => Plan::Resolve {
            key: key.clone(),
            as_of: *as_of,
        },
        Stmt::Cluster { entity, as_of } => Plan::Cluster {
            entity: entity.clone(),
            as_of: *as_of,
        },
        Stmt::Hypotheses {
            from,
            to,
            etype,
            as_of,
        } => Plan::Hypotheses {
            from: from.clone(),
            to: to.clone(),
            etype: etype.clone(),
            as_of: *as_of,
        },
        Stmt::Why {
            target,
            max_depth,
            until,
            valid_at,
            as_of,
        } => Plan::Why {
            target: target.clone(),
            max_depth: *max_depth,
            until: until.clone(),
            valid_at: *valid_at,
            as_of: *as_of,
        },
        Stmt::History {
            valor,
            atributo,
            valid_at,
            as_of,
            proof,
        } => Plan::History {
            valor: valor.clone(),
            atributo: atributo.clone(),
            valid_at: *valid_at,
            as_of: *as_of,
            proof: *proof,
        },
        Stmt::Community {
            node,
            leiden,
            as_of,
        } => Plan::Community {
            node: node.clone(),
            leiden: *leiden,
            as_of: *as_of,
        },
        Stmt::Metrics { node, as_of } => Plan::Metrics {
            node: node.clone(),
            as_of: *as_of,
        },
        Stmt::Decide { as_of } => Plan::Decide { as_of: *as_of },
        Stmt::Simulate {
            op,
            from,
            to,
            etype,
            then,
        } => Plan::Simulate {
            op: *op,
            from: from.clone(),
            to: to.clone(),
            etype: etype.clone(),
            then: Box::new(plan(then)),
        },
        Stmt::Adapt { as_of } => Plan::Adapt { as_of: *as_of },
        Stmt::Create(c) => Plan::Append {
            label: c.label.clone(),
            props: c.props.clone(),
        },
    }
}

/// Render a plan as indented text — the EXPLAIN output.
pub fn render(plan: &Plan) -> String {
    match plan {
        Plan::ScanFilter {
            var,
            label,
            conditions,
            valid_at,
            as_of,
            order_by,
            returns,
            limit,
        } => {
            let mut s = String::from("ScanFilter\n");
            s += &format!("  var = {var}\n");
            if let Some(l) = label {
                s += &format!("  label = {l}\n");
            }
            for (op, c) in conditions {
                s += &format!("  cond[{op:?}] {:?} {:?} {:?}\n", c.lhs, c.cmp, c.rhs);
            }
            if let Some(t) = valid_at {
                s += &format!("  ValidAt({t:?})\n");
            }
            if let Some(a) = as_of {
                s += &format!("  AsOf({a:?})\n");
            }
            if let Some((key, asc)) = order_by {
                match key {
                    OrderKey::Field(f) => s += &format!("  OrderBy({f}, asc={asc})\n"),
                    OrderKey::Dist(kind, v) => {
                        s += &format!("  OrderBy(DIST_{kind:?}[{} dims], asc={asc})\n", v.len())
                    }
                }
            }
            if let Some(l) = limit {
                s += &format!("  Limit({l})\n");
            }
            if !returns.is_empty() {
                s += &format!("  Project({returns:?})\n");
            }
            s
        }
        Plan::Recall { text, k, as_of } => {
            format!("Recall(two-stage)\n  text = {text:?}\n  k = {k}\n  as_of = {as_of:?}\n")
        }
        Plan::Nearest { vector, k, as_of } => format!(
            "Nearest(ANN)\n  dims = {}\n  k = {k}\n  as_of = {as_of:?}\n",
            vector.len()
        ),
        Plan::Provenance { id } => format!("ProvenanceExpand\n  id = {id}\n"),
        Plan::GraphMatch {
            from_var,
            from_label,
            to_var,
            to_label,
            rel_var,
            rel_type,
            conditions,
            valid_at,
            as_of,
            order_by,
            limit,
            ..
        } => {
            // Auditoria 2026-09-05: o EXPLAIN escondia os rótulos dos nós — o
            // utilizador escrevia `(a:Pessoa)`, o planner descartava-o e o
            // plano impresso dizia só `(a)`. O que o planner recebeu tem de
            // aparecer aqui, mesmo (sobretudo) quando não é suportado.
            let rotulo = |l: &Option<String>| l.as_ref().map(|t| format!(":{t}")).unwrap_or_default();
            let mut s = format!(
                "GraphMatch\n  ({from_var}{})-[{rel_var}{}]->({to_var}{})\n",
                rotulo(from_label),
                rel_type
                    .as_ref()
                    .map(|t| format!(":{t}"))
                    .unwrap_or_default(),
                rotulo(to_label),
            );
            for (op, c) in conditions {
                s += &format!("  cond[{op:?}] {:?} {:?} {:?}\n", c.lhs, c.cmp, c.rhs);
            }
            if let Some(t) = valid_at {
                s += &format!("  ValidAt({t:?})\n");
            }
            if let Some(a) = as_of {
                s += &format!("  AsOf({a:?})\n");
            }
            if let Some((key, asc)) = order_by {
                match key {
                    OrderKey::Field(f) => s += &format!("  OrderBy({rel_var}.{f}, asc={asc})\n"),
                    OrderKey::Dist(kind, v) => {
                        s += &format!("  OrderBy(DIST_{kind:?}[{} dims], asc={asc})\n", v.len())
                    }
                }
            }
            if let Some(l) = limit {
                s += &format!("  Limit({l})\n");
            }
            s
        }
        Plan::Neighbors { node, etype, as_of } => format!(
            "GraphNeighbors\n  node = {node}\n  etype = {etype:?}\n  as_of = {as_of:?}\n"
        ),
        Plan::Traverse { start, max_depth, as_of } => format!(
            "GraphTraverse(BFS)\n  start = {start}\n  max_depth = {max_depth}\n  as_of = {as_of:?}\n"
        ),
        Plan::Fuse { text, vector, node, k, as_of } => format!(
            "HybridFusion(graph+vector+text)\n  anchor = {node}\n  text = {text:?}\n  dims = {}\n  k = {k}\n  as_of = {as_of:?}\n",
            vector.len()
        ),
        Plan::Resolve { key, as_of } => {
            format!("EntityResolve\n  key = {key}\n  as_of = {as_of:?}\n")
        }
        Plan::Cluster { entity, as_of } => {
            format!("EntityCluster\n  entity = {entity}\n  as_of = {as_of:?}\n")
        }
        Plan::Hypotheses { from, to, etype, as_of } => format!(
            "HypothesisGraph\n  edge = ({from})-[{etype}]->({to})\n  as_of = {as_of:?}\n"
        ),
        Plan::Why { target, max_depth, until, valid_at, as_of } => format!(
            "CausalTrace(WHY)\n  target = {target}\n  max_depth = {max_depth:?}\n  until = {until:?}\n  valid_at = {valid_at:?}\n  as_of = {as_of:?}\n"
        ),
        Plan::History { valor, atributo, valid_at, as_of, proof } => format!(
            "DocumentHistory\n  {atributo} = {valor}\n  valid_at = {valid_at:?}\n  as_of = {as_of:?}\n  proof = {proof}\n"
        ),
        Plan::Community { node, leiden, as_of } => {
            let algo = if *leiden { "Leiden" } else { "ConnectedComponents" };
            format!("GraphCommunity({algo})\n  node = {node}\n  as_of = {as_of:?}\n")
        }
        Plan::Metrics { node, as_of } => {
            format!("GraphMetrics\n  node = {node}\n  as_of = {as_of:?}\n")
        }
        Plan::Decide { as_of } => format!("DecisionEngine(act)\n  as_of = {as_of:?}\n"),
        Plan::Adapt { as_of } => format!("AdaptiveLearner\n  as_of = {as_of:?}\n"),
        Plan::Simulate { op, from, to, etype, then } => {
            let inner = render(then)
                .lines()
                .map(|l| format!("    {l}"))
                .collect::<Vec<_>>()
                .join("\n");
            format!(
                "Counterfactual({op:?})\n  edge = ({from})-[{etype}]->({to})\n  then =\n{inner}\n"
            )
        }
        Plan::Append { label, props } => {
            format!(
                "Append(log)\n  label = {label:?}\n  props = {}\n",
                props.len()
            )
        }
    }
}

/// Renderiza o plano e, quando o caminho de acesso escolhido é o skip-scan por
/// zone maps, pede ao backend a mesma decisão de pruning que a execução usaria.
/// Os contadores viajam no próprio resultado, portanto queries concorrentes não
/// partilham um slot global de estatísticas — mas o probe NÃO é somente-leitura:
/// `scan_builtin_eq` actualiza a EMA de caminhos de acesso e o slot
/// `last_pruned_scan` do backend. Razão a mais para só o disparar no ramo em que
/// a execução também o dispararia (auditoria 2026-09-05).
pub fn explain_with_backend(plan: &Plan, be: &dyn QueryBackend) -> Result<String, HeraclitusError> {
    let mut out = render(plan);
    let Plan::ScanFilter {
        conditions,
        as_of,
        label,
        ..
    } = plan
    else {
        return Ok(out);
    };
    // Auditoria 2026-09-05: o EXPLAIN consultava UM só hint — o do skip-scan —
    // enquanto o executor decide por uma cascata de quatro. Para
    // `WHERE n.kind = "X" AND n.agent_id = "a"` imprimia contadores de I/O de
    // um plano que a query nunca faria (a execução resolve por `_kind` no
    // índice de atributos) e escondia o caminho real. Agora os dois lados lêem
    // a MESMA função.
    let (field, value) = match caminho_de_acesso(conditions, label.as_deref()) {
        CaminhoAcesso::AttrEq(chave, valor) => {
            out.push_str(&format!("AttrIndex\n  key = {chave}\n  value = {valor}\n"));
            return Ok(out);
        }
        CaminhoAcesso::AttrRange(chave, min, max) => {
            out.push_str(&format!(
                "AttrRangeIndex\n  key = {chave}\n  min = {min:?}\n  max = {max:?}\n"
            ));
            return Ok(out);
        }
        CaminhoAcesso::RotuloKind(rotulo) => {
            out.push_str(&format!(
                "AttrIndex\n  key = _kind\n  value = {rotulo}\n  \
                 fallback = window scan (se o índice não tiver o rótulo)\n"
            ));
            return Ok(out);
        }
        CaminhoAcesso::Janela => {
            out.push_str("WindowScan\n  (nenhum índice aplicável ao WHERE)\n");
            return Ok(out);
        }
        CaminhoAcesso::BuiltinSkip(chave, valor) => (chave, valor),
    };
    let bound = resolve_as_of(as_of, be)?;
    // A mesma precedência do executor: índice completo do builtin primeiro.
    if let Some(lsns) = be.builtin_eq_lsns(&field, &value, bound)? {
        out.push_str(&format!(
            "BuiltinIndex\n  key = {field}\n  value = {value}\n  candidates = {}\n",
            lsns.len()
        ));
        return Ok(out);
    }
    let Some(probe) = be.scan_builtin_eq(&field, &value, bound)? else {
        out.push_str("StoragePruning\n  capability = unavailable (conservative scan)\n");
        return Ok(out);
    };
    let Some(stats) = probe.stats else {
        out.push_str(&format!(
            "StoragePruning\n  matched candidates = {}\n  counters = unavailable\n",
            probe.rows.len()
        ));
        return Ok(out);
    };
    out.push_str(&format!(
        concat!(
            "StoragePruning\n",
            "  segments total = {}\n",
            "  manifest pruned = {}\n",
            "  HRKI pruned = {}\n",
            "  segments read = {}\n",
            "  blocks candidate = {}\n",
            "  blocks pruned = {}\n",
            "  blocks read = {}\n",
            "  bytes candidate = {}\n",
            "  bytes pruned = {}\n",
            "  bytes physical read = {}\n",
            "  bytes decompressed = {}\n",
            "  matched candidates = {}\n"
        ),
        stats.segments_total,
        stats.manifest_pruned,
        stats.hrki_pruned,
        stats.segments_read,
        stats.blocks_candidate,
        stats.blocks_pruned,
        stats.blocks_read,
        stats.bytes_candidate,
        stats.bytes_pruned,
        stats.bytes_physical_read,
        stats.bytes_decompressed,
        probe.rows.len(),
    ));
    Ok(out)
}

fn episode_to_json(lsn: Lsn, e: &Episode) -> Json {
    json!({
        "lsn": lsn,
        "id": e.id.to_string(),
        "agent_id": e.agent_id,
        "session_id": e.session_id,
        "kind": kind_label(&e.kind),
        "content": String::from_utf8_lossy(&e.content),
        "attrs": e.attrs,
        "ts_hlc": e.ts_hlc,
        "recorded_at": data::iso_ms_utc((e.ts_hlc >> 16) as i64),
        "valid_from": e.valid_from,
        "valid_to": e.valid_to,
        // Provenance parents travel with the node so a windowed graph can draw
        // its edges with zero extra queries (the on-demand dashboard relies on
        // this: in-window edges are free, no per-node provenance lookup).
        "parents": e.parents.iter().map(|p| p.to_string()).collect::<Vec<_>>(),
    })
}

/// Rótulo limpo do kind para filtros/labels: variantes conhecidas → o seu nome,
/// `Custom(s)` → a string interna `s`. Sem isto, `Custom("ItemLicitacao")`
/// formatava-se como `Custom("ItemLicitacao")` e nunca casava com `MATCH
/// (n:ItemLicitacao)` nem com `WHERE n.kind = "ItemLicitacao"` (kinds Custom
/// — gerados pela ingestão de dados — eram invisíveis às queries por tipo).
fn kind_label(k: &EventKind) -> String {
    // Delega na definicao canonica do core: o indice de atributos guarda
    // `_kind` com ESTE rotulo, logo divergir aqui devolveria zero linhas.
    k.label()
}

fn field_of(lsn: Lsn, e: &Episode, field: &str) -> Option<Json> {
    match field {
        "lsn" => Some(json!(lsn)),
        "id" => Some(json!(e.id.to_string())),
        "agent_id" => Some(json!(e.agent_id)),
        "session_id" => Some(json!(e.session_id)),
        // `tipo` é alias de `kind`; ambos devolvem o rótulo limpo (ver kind_label).
        "kind" | "tipo" => Some(json!(kind_label(&e.kind))),
        "content" => Some(json!(String::from_utf8_lossy(&e.content))),
        "ts_hlc" => Some(json!(e.ts_hlc)),
        "recorded_at" => Some(json!(data::iso_ms_utc((e.ts_hlc >> 16) as i64))),
        "valid_from" if e.valid_from.is_some() => Some(json!(e.valid_from)),
        "valid_to" if e.valid_to.is_some() => Some(json!(e.valid_to)),
        other => e.attrs.get(other).map(|v| json!(v)),
    }
}

fn eval_operand(op: &Operand, lsn: Lsn, e: &Episode) -> Option<Json> {
    match op {
        Operand::Prop(_, field) => field_of(lsn, e, field),
        Operand::Ident(field) => field_of(lsn, e, field),
        Operand::Num(n) => Some(json!(n)),
        Operand::Int(n) => Some(json!(n)),
        Operand::Str(s) => Some(json!(s)),
        Operand::Dist(kind, v) => eval_dist(*kind, v, e).map(|d| json!(d)),
    }
}

/// Distância do embedding do episódio ao vetor literal da query, na Variedade
/// Produto (curvaturas da assinatura default do manifold). `None` quando o
/// episódio não tem embedding — a condição simplesmente não casa.
///
/// Auditoria 2026-09-05: a dimensão é validada AQUI, o único ponto onde a
/// query e o embedding se encontram (a gramática só exige `number (","
/// number)*` e nunca vê os embeddings). As funções do manifold iteram com
/// `zip`, truncam pela mais curta e devolvem `f64` — não têm como sinalizar
/// erro —, portanto um vetor de dimensão errada produzia uma distância
/// calculada só sobre o prefixo: um embedding `[0.1, 0.2, 5000.0]` casava
/// `DIST_EUC([0.1, 0.2]) < 0.001`, e um episódio SEM componente hiperbólica
/// dava `zip` vazio, distância 0.0, e era "o mais próximo de todos".
/// Igualdade ESTRITA porque a truncagem é simétrica: um `q` mais longo mente
/// tanto como um mais curto. `DIST_PRODUCT` já rejeitava a mesma entrada.
fn eval_dist(kind: DistKind, q: &[f32], e: &Episode) -> Option<f64> {
    eval_dist_point(kind, q, e.embedding.as_ref()?)
}

/// O corpo de [`eval_dist`] sobre um ponto: é a MESMA função que mede o
/// episódio e o vetor residente no índice, para que as duas medidas sejam
/// bit a bit iguais quando o ponto é o mesmo.
fn eval_dist_point(kind: DistKind, q: &[f32], emb: &heraclitus_core::ProductPoint) -> Option<f64> {
    let sig = &heraclitus_manifold::ProductMetric::default().sig;
    Some(match kind {
        DistKind::Hyp => (q.len() == emb.hyp.len())
            .then(|| heraclitus_manifold::dist_hyp(q, &emb.hyp, -sig.k1))?,
        DistKind::Sph => (q.len() == emb.sph.len())
            .then(|| heraclitus_manifold::dist_sph(q, &emb.sph, sig.k2))?,
        DistKind::Euc => {
            (q.len() == emb.euc.len()).then(|| heraclitus_manifold::dist_euc(q, &emb.euc))?
        }
        DistKind::Product => {
            // O vetor plano da query é fatiado pelas dimensões do PRÓPRIO
            // episódio (a mesma convenção do canal vetorial do FUSE).
            let (a, b) = (emb.hyp.len(), emb.sph.len());
            if q.len() != a + b + emb.euc.len() {
                return None;
            }
            let qp = heraclitus_core::ProductPoint {
                hyp: q[..a].to_vec(),
                sph: q[a..a + b].to_vec(),
                euc: q[a + b..].to_vec(),
            };
            heraclitus_manifold::ProductMetric::default().dist(&qp, emb)
        }
    })
}

#[derive(Clone, Copy)]
enum Numeric {
    Int(i128),
    Float(f64),
}

fn numeric(j: &Json) -> Option<Numeric> {
    if let Some(n) = j.as_i64() {
        return Some(Numeric::Int(i128::from(n)));
    }
    if let Some(n) = j.as_u64() {
        return Some(Numeric::Int(i128::from(n)));
    }
    if let Some(n) = j.as_f64() {
        return Some(Numeric::Float(n));
    }
    let s = j.as_str()?.trim();
    s.parse::<i128>()
        .ok()
        .map(Numeric::Int)
        .or_else(|| s.parse::<f64>().ok().map(Numeric::Float))
}

/// Compara inteiro e float sem arredondar o inteiro. O cast do float é feito
/// somente após testar seus limites; a parte fracionária desempata a truncagem.
fn cmp_int_float(i: i128, f: f64) -> Option<std::cmp::Ordering> {
    use std::cmp::Ordering;
    if f.is_nan() {
        return None;
    }
    if f >= -(i128::MIN as f64) {
        return Some(Ordering::Less);
    }
    if f < i128::MIN as f64 {
        return Some(Ordering::Greater);
    }
    Some(i.cmp(&(f as i128)).then_with(|| {
        if f.fract() > 0.0 {
            Ordering::Less
        } else if f.fract() < 0.0 {
            Ordering::Greater
        } else {
            Ordering::Equal
        }
    }))
}

fn cmp_numeric(a: Numeric, b: Numeric) -> Option<std::cmp::Ordering> {
    match (a, b) {
        (Numeric::Int(x), Numeric::Int(y)) => Some(x.cmp(&y)),
        (Numeric::Float(x), Numeric::Float(y)) => x.partial_cmp(&y),
        (Numeric::Int(x), Numeric::Float(y)) => cmp_int_float(x, y),
        (Numeric::Float(x), Numeric::Int(y)) => cmp_int_float(y, x).map(|o| o.reverse()),
    }
}

#[cfg(test)]
mod numeric_regressions_g4 {
    use super::*;

    #[test]
    fn mixed_integer_float_comparisons_keep_the_integer_bits() {
        use std::cmp::Ordering::*;
        let cases = [
            (i128::from(u64::MAX), u64::MAX as f64, Less),
            (i128::from(i64::MIN), i64::MIN as f64, Equal),
            ((1i128 << 53) + 1, (1u64 << 53) as f64, Greater),
            (-(1i128 << 53) - 1, -((1u64 << 53) as f64), Less),
            (0, -0.0, Equal),
            (2, 2.5, Less),
            (-2, -2.5, Greater),
            (i128::MAX, -(i128::MIN as f64), Less),
            (i128::MIN, i128::MIN as f64, Equal),
        ];
        for (integer, float, expected) in cases {
            assert_eq!(
                cmp_numeric(Numeric::Int(integer), Numeric::Float(float)),
                Some(expected)
            );
            assert_eq!(
                cmp_numeric(Numeric::Float(float), Numeric::Int(integer)),
                Some(expected.reverse())
            );
        }
        assert!(cmp_json(&json!(u64::MAX), &json!(u64::MAX - 1), Cmp::Gt));
        // Duas strings continuam lexicográficas (identificadores com zeros).
        assert!(!cmp_json(&json!("001"), &json!("1"), Cmp::Eq));
    }
}

fn cmp_json(a: &Json, b: &Json, cmp: Cmp) -> bool {
    // Coerção numérica: attrs vivem como STRINGS no Episode; se um dos lados é
    // um número genuíno e o outro é uma string numérica, compara-se como
    // números — sem isto, `WHERE n.valor > 10` nunca casava (string vs número
    // caía no caminho de strings e devolvia None). Strings puras dos dois
    // lados continuam a comparar lexicograficamente (CPFs com zeros à esquerda
    // não mudam de semântica).
    let ord = if a.is_number() || b.is_number() {
        numeric(a)
            .zip(numeric(b))
            .and_then(|(x, y)| cmp_numeric(x, y))
    } else {
        a.as_str().and_then(|x| b.as_str().map(|y| x.cmp(y)))
    };
    match (ord, cmp) {
        (Some(o), Cmp::Eq) => o.is_eq(),
        (Some(o), Cmp::Ne) => !o.is_eq(),
        (Some(o), Cmp::Gt) => o.is_gt(),
        (Some(o), Cmp::Lt) => o.is_lt(),
        (Some(o), Cmp::Ge) => o.is_ge(),
        (Some(o), Cmp::Le) => o.is_le(),
        (None, Cmp::Ne) => true,
        (None, _) => false,
    }
}

/// Todas as versões de um documento, da primeira à última.
///
/// A versão em vigor é a mais recente das que valem no instante pedido (ou a mais
/// recente de todas, sem `VALID AT`): uma correção gravada depois substitui a
/// anterior mesmo que fale do mesmo período.
fn historico(
    be: &dyn QueryBackend,
    atributo: &str,
    valor: &str,
    valida: Option<u64>,
    bound: Option<Lsn>,
    proof: bool,
) -> Result<Json, HeraclitusError> {
    let limite = bound.unwrap_or(Lsn::MAX);
    let tem = |e: &Episode| {
        field_of(0, e, atributo).is_some_and(|v| v.as_str().is_some_and(|v| v.trim() == valor))
    };
    let mut versoes: Vec<(Lsn, Episode)> = match be.attr_lookup_lsns(atributo, valor, bound)? {
        Some(lsns) => {
            if lsns.len() > QUERY_SCAN_CAP {
                return Err(HeraclitusError::ResourceExhausted(format!(
                    "o documento tem mais de {QUERY_SCAN_CAP} versões"
                )));
            }
            let mut v = Vec::with_capacity(lsns.len());
            for lsn in lsns {
                v.extend(be.read_lsn(lsn)?);
            }
            v
        }
        None => be.scan(bound)?,
    };
    versoes.retain(|(lsn, e)| *lsn < limite && tem(e));
    versoes.sort_by_key(|(lsn, _)| *lsn);
    let vale = |e: &Episode| valida.is_none_or(|t| valid_at_matches(e, t));
    let em_vigor = versoes
        .iter()
        .rev()
        .find(|(_, e)| vale(e))
        .map(|(lsn, _)| *lsn);
    let linhas: Vec<Json> = versoes
        .iter()
        .enumerate()
        .filter(|(_, (_, e))| vale(e))
        .map(|(i, (lsn, e))| {
            let mut j = episode_to_json(*lsn, e);
            j["version"] = json!(i + 1);
            j["replaces"] = json!(i.checked_sub(1).map(|a| versoes[a].0));
            j["replaced_by"] = json!(versoes.get(i + 1).map(|p| p.0));
            j["in_force"] = json!(Some(*lsn) == em_vigor);
            j
        })
        .collect();
    let mut out = json!({
        "document": valor,
        "attribute": atributo,
        "total_versions": versoes.len(),
        "in_force": em_vigor,
        "versions": linhas,
    });
    if proof {
        let lsns: Vec<Lsn> = versoes
            .iter()
            .filter(|(_, e)| vale(e))
            .map(|(lsn, _)| *lsn)
            .collect();
        out["evidence"] = if lsns.is_empty() {
            Json::Null
        } else {
            be.evidence(&lsns)?
        };
    }
    Ok(out)
}

/// Bi-temporalidade (VALID AT t): o facto é válido em `t` se
/// `valid_from <= t` (ausente = desde sempre) E `t < valid_to` (ausente =
/// ainda válido). Intervalo meio-aberto `[from, to)` — a mesma convenção dos
/// intervalos de LSN. Um facto sem valid time é atemporal e passa sempre.
/// Lê primeiro os campos NATIVOS do Episode (FORMAT v4); attrs são o
/// fallback de compatibilidade (a convenção pré-v4).
///
/// Auditoria 2026-09-05: a comparação é EXACTA em `u64`. O tempo do mundo é
/// escolhido pelo cliente e não é validado em lado nenhum — em nanossegundos
/// desde a época (~1,8e18) passa 2^53 e a mantissa de 53 bits do `f64`
/// colapsava todos os valores de um mesmo quantum (256 ns), invertendo a
/// comparação nas duas fronteiras: `valid_from = 2^53+1` casava em `t = 2^53`
/// (o facto ainda não começou) e `valid_to = 2^53+1` deixava de casar em
/// `t = 2^53` (ainda dentro do intervalo). As funções irmãs — o filtro de
/// arestas aqui ao lado e o `temporal.rs` — sempre compararam em `u64`. O
/// `f64` fica reservado ao único caso que o exige: um attr não inteiro
/// ("1000.5"), que antes era aceite e não pode passar silenciosamente a
/// atemporal.
fn valid_at_matches(e: &Episode, t: u64) -> bool {
    enum Limite {
        Exacto(u64),
        Aprox(f64),
    }
    let limite = |nativo: Option<u64>, chave: &str| -> Option<Limite> {
        if let Some(v) = nativo {
            return Some(Limite::Exacto(v));
        }
        let s = e.attrs.get(chave)?.trim();
        s.parse::<u64>()
            .ok()
            .map(Limite::Exacto)
            .or_else(|| s.parse::<f64>().ok().map(Limite::Aprox))
            // Um atributo com uma data escrita: aqui não há quem diga o fuso.
            .or_else(|| {
                let d = data::ler_iso(s)?.inicio(data::Fuso::UTC);
                Some(Limite::Exacto(u64::try_from(d).unwrap_or(0)))
            })
    };
    let from_ok = match limite(e.valid_from, "valid_from") {
        None => true,
        Some(Limite::Exacto(from)) => from <= t,
        Some(Limite::Aprox(from)) => from <= t as f64,
    };
    let to_ok = match limite(e.valid_to, "valid_to") {
        None => true,
        Some(Limite::Exacto(to)) => t < to,
        Some(Limite::Aprox(to)) => (t as f64) < to,
    };
    from_ok && to_ok
}

/// Avalia a lista `(op, cond)` com precedência SQL: **AND liga mais forte que
/// OR** — `A OR B AND C` = `A OR (B AND C)`. (Correção R19: a avaliação
/// anterior era estritamente esquerda→direita, o que dava `(A OR B) AND C`.)
/// Lista vazia = sem filtro = `true`.
fn eval_bool(conditions: &[(BoolOp, Condition)], mut hit: impl FnMut(&Condition) -> bool) -> bool {
    if conditions.is_empty() {
        return true;
    }
    let mut any = false; // OR dos grupos AND já fechados
    let mut cur = true; // grupo AND corrente
    for (op, c) in conditions {
        let h = hit(c);
        match op {
            BoolOp::First => cur = h,
            BoolOp::And => cur = cur && h,
            BoolOp::Or => {
                any = any || cur;
                cur = h;
            }
        }
    }
    any || cur
}

fn matches(conditions: &[(BoolOp, Condition)], lsn: Lsn, e: &Episode) -> bool {
    eval_bool(conditions, |c| {
        let lhs = eval_operand(&c.lhs, lsn, e);
        let rhs = eval_operand(&c.rhs, lsn, e);
        match (lhs, rhs) {
            (Some(a), Some(b)) => cmp_json(&a, &b, c.cmp),
            _ => false,
        }
    })
}

/// Avalia um operando no CONTEXTO de uma aresta do GraphMatch (correção R1):
/// as variáveis do padrão resolvem para from/to/edge_id, e `r.type`/`r.belief`/
/// `r.id` para os campos da aresta. Campo desconhecido ⇒ `None` — a condição
/// não casa (a mesma regra do ScanFilter para attrs inexistentes).
fn eval_edge_operand(
    op: &Operand,
    r: &EdgeRow,
    from_var: &str,
    to_var: &str,
    rel_var: &str,
) -> Option<Json> {
    match op {
        Operand::Num(n) => Some(json!(n)),
        Operand::Int(n) => Some(json!(n)),
        Operand::Str(s) => Some(json!(s)),
        Operand::Dist(..) => None, // sem embedding num contexto de aresta
        Operand::Ident(v) => {
            if v == from_var {
                Some(json!(r.from))
            } else if v == to_var {
                Some(json!(r.to))
            } else if v == rel_var {
                Some(json!(r.edge_id))
            } else {
                None
            }
        }
        Operand::Prop(v, f) => {
            if v == rel_var {
                match f.as_str() {
                    "type" => Some(json!(r.etype)),
                    "belief" => Some(json!(r.belief)),
                    "id" => Some(json!(r.edge_id)),
                    _ => None,
                }
            } else if v == from_var && f == "id" {
                Some(json!(r.from))
            } else if v == to_var && f == "id" {
                Some(json!(r.to))
            } else {
                None
            }
        }
    }
}

/// Campos de aresta que o ORDER BY de um padrão de relação aceita. O parser
/// perde o prefixo da variável (`r.belief` → `belief`), por isso a chave
/// resolve sempre contra a ARESTA: `id` é o edge id (não `b.id`).
fn edge_order_field(field: &str) -> Result<(), HeraclitusError> {
    match field {
        "id" | "type" | "etype" | "belief" | "from" | "to" => Ok(()),
        outro => Err(HeraclitusError::Query(format!(
            "ORDER BY {outro}: um padrão de relação só ordena por id, type, belief, from ou to"
        ))),
    }
}

fn edge_order_value(r: &EdgeRow, field: &str) -> Json {
    match field {
        "id" => json!(r.edge_id),
        "type" | "etype" => json!(r.etype),
        "belief" => json!(r.belief),
        "from" => json!(r.from),
        "to" => json!(r.to),
        _ => Json::Null,
    }
}

/// Pós-filtro do GraphMatch (correção R1): TODAS as condições do WHERE são
/// revalidadas contra cada aresta — antes, só as igualdades src/dst/etype eram
/// empurradas e o resto era silenciosamente ignorado (resultados errados).
fn edge_matches(
    conditions: &[(BoolOp, Condition)],
    r: &EdgeRow,
    from_var: &str,
    to_var: &str,
    rel_var: &str,
) -> bool {
    eval_bool(conditions, |c| {
        let lhs = eval_edge_operand(&c.lhs, r, from_var, to_var, rel_var);
        let rhs = eval_edge_operand(&c.rhs, r, from_var, to_var, rel_var);
        match (lhs, rhs) {
            (Some(a), Some(b)) => cmp_json(&a, &b, c.cmp),
            _ => false,
        }
    })
}

/// Ordem total para ORDER BY (correção R3): números (com coerção de strings
/// numéricas, a mesma do `cmp_json`) comparam numericamente e vêm primeiro;
/// o resto compara lexicograficamente. Antes tudo era comparado como string
/// JSON — `ORDER BY n.lsn ASC` dava [0,1,10,11,2,...].
fn cmp_order(a: &Json, b: &Json) -> std::cmp::Ordering {
    match (numeric(a), numeric(b)) {
        (Some(x), Some(y)) => cmp_numeric(x, y).unwrap_or_else(|| {
            let float = |v| match v {
                Numeric::Int(n) => n as f64,
                Numeric::Float(n) => n,
            };
            float(x).total_cmp(&float(y))
        }),
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (None, None) => a.to_string().cmp(&b.to_string()),
    }
}

/// Chave de ordenação de uma linha, calculada UMA vez.
enum ChaveOrdem {
    Json(Json),
    Dist(f64),
}

fn chave_de(key: &OrderKey, l: Lsn, e: &Episode) -> ChaveOrdem {
    match key {
        OrderKey::Field(field) => ChaveOrdem::Json(field_of(l, e, field).unwrap_or(Json::Null)),
        // Sem embedding vai para o fim (asc), como sempre foi.
        OrderKey::Dist(kind, v) => {
            ChaveOrdem::Dist(eval_dist(*kind, v, e).unwrap_or(f64::INFINITY))
        }
    }
}

/// A MESMA ordem que o `sort_by` anterior: `cmp_order` para campos (R3),
/// `total_cmp` para distâncias; DESC é a inversa.
fn cmp_chave(a: &ChaveOrdem, b: &ChaveOrdem, asc: bool) -> std::cmp::Ordering {
    let ord = match (a, b) {
        (ChaveOrdem::Json(x), ChaveOrdem::Json(y)) => cmp_order(x, y),
        (ChaveOrdem::Dist(x), ChaveOrdem::Dist(y)) => x.total_cmp(y),
        // Uma só chave por consulta: nunca se misturam.
        _ => std::cmp::Ordering::Equal,
    };
    if asc {
        ord
    } else {
        ord.reverse()
    }
}

/// Ordenação estável por chave pré-calculada, cortada nas primeiras `k`.
fn ordenar_por_chave(
    rows: Vec<(Lsn, Episode)>,
    key: &OrderKey,
    asc: bool,
    k: usize,
) -> Vec<(Lsn, Episode)> {
    let chaves: Vec<ChaveOrdem> = rows.iter().map(|(l, e)| chave_de(key, *l, e)).collect();
    let mut idx: Vec<usize> = (0..rows.len()).collect();
    // `sort_by` é estável: empates mantêm a ordem de chegada.
    idx.sort_by(|&a, &b| cmp_chave(&chaves[a], &chaves[b], asc));
    idx.truncate(k);
    let mut slots: Vec<Option<(Lsn, Episode)>> = rows.into_iter().map(Some).collect();
    idx.into_iter().filter_map(|i| slots[i].take()).collect()
}

/// Acima disto as lacunas do índice estão tão fragmentadas que lê-las troço a
/// troço custaria mais do que o varrimento por páginas que o atalho substitui.
const ATALHO_VETORIAL_MAX_TROCOS: usize = 1024;

/// LSNs que o atalho olha de cada vez, para a memória que usa não crescer com
/// o log.
const ATALHO_VETORIAL_JANELA: u64 = 1 << 20;

/// Top-k exacto de `ORDER BY DIST_*(...) ASC LIMIT k` a partir dos vetores
/// residentes do backend, sem descodificar a janela inteira do log.
///
/// Soak nightly de 20/10/2026: `MATCH (n) RETURN n ORDER BY DIST_HYP([...])
/// ASC LIMIT 10` lia e descodificava todos os episódios da janela a cada
/// consulta — p50 de 28 → 855 ms entre 9,6 mil e 81,8 mil eventos. O índice
/// vetorial já tem em memória o embedding de quase todos eles.
///
/// O resultado é o MESMO do varrimento, linha a linha e pela mesma ordem:
/// - cada LSN de `[lo, hi)` entra com a chave que o varrimento lhe daria. Os
///   residentes, pela distância ao ponto do índice; os que faltam na lista
///   (sem embedding, `AgentEvidence`, frames H-VM, `EventId` repetido, escrita
///   ainda em voo) são lidos do log e medidos no próprio episódio;
/// - a ordem é (chave, LSN), a do `Acumulador` sobre um varrimento por LSN
///   crescente, com `+inf` para quem não tem embedding;
/// - cada linha hidratada é medida de novo no episódio lido. Uma diferença (um
///   crypto-shred que apagou o embedding, um índice desactualizado) devolve
///   `None` e o planner varre como antes. Uma linha que não chegou a ser
///   hidratada não pode esconder uma melhor: o log é imutável, e a única
///   mudança que o episódio lido pode ter face ao ponto residente é perder o
///   embedding, o que só o empurra para `+inf`, para o fim.
///
/// Só ASC, por causa desse último ponto: em DESC o `+inf` vem primeiro, e um
/// embedding que deixou de se ler saltaria para a frente sem ser visto.
///
/// O tamanho da janela não conta: não se materializa nada, e por isso o tecto
/// QUERY_SCAN_CAP, que é o do varrimento, aqui não se aplica.
///
/// `None` também quando o atalho não se aplica ou não compensa: mais lacunas do
/// que residentes, lacunas muito fragmentadas, ou filtros que
/// rejeitam tantas linhas que a hidratação uma a uma deixaria de ser barata.
fn topk_por_vetores_residentes(
    be: &dyn QueryBackend,
    kind: DistKind,
    q: &[f32],
    k: usize,
    lo: Lsn,
    hi: Lsn,
    aceita: &dyn Fn(Lsn, &Episode) -> bool,
) -> Result<Option<Vec<(Lsn, Episode)>>, HeraclitusError> {
    // Quase sempre bastam poucos, e quantos menos se guardam, mais as normas
    // afastam. Se um filtro os gastar todos, tenta-se com folga.
    for minimo in [256, 4096] {
        let r = topk_com_orcamento(
            be,
            kind,
            q,
            k,
            k.saturating_mul(8).max(minimo),
            lo,
            hi,
            aceita,
        )?;
        match r {
            Ok(linhas) => return Ok(Some(linhas)),
            Err(Desiste::Orcamento) if k.saturating_mul(8) < 4096 => {}
            Err(_) => return Ok(None),
        }
    }
    Ok(None)
}

/// Porque é que o atalho não respondeu.
enum Desiste {
    /// O índice não serve para esta janela.
    Indice,
    /// Gastaram-se as linhas que se guardaram, e ainda faltavam.
    Orcamento,
}

#[allow(clippy::too_many_arguments)]
fn topk_com_orcamento(
    be: &dyn QueryBackend,
    kind: DistKind,
    q: &[f32],
    k: usize,
    orcamento: usize,
    lo: Lsn,
    hi: Lsn,
    aceita: &dyn Fn(Lsn, &Episode) -> bool,
) -> Result<Result<Vec<(Lsn, Episode)>, Desiste>, HeraclitusError> {
    if hi <= lo {
        return Ok(Err(Desiste::Indice));
    }
    let chave = |d: Option<f64>| d.unwrap_or(f64::INFINITY);
    let ordem = |a: &(f64, Lsn), b: &(f64, Lsn)| a.0.total_cmp(&b.0).then(a.1.cmp(&b.1));
    // Só se olha para as primeiras `orcamento`, e uma a mais para saber se acabaram.
    let ficar_com_as_melhores = |v: &mut Vec<(f64, Lsn)>| {
        if v.len() > orcamento + 1 {
            v.select_nth_unstable_by(orcamento, ordem);
            v.truncate(orcamento + 1);
        }
    };
    let mut entradas: Vec<(f64, Lsn)> = Vec::new();
    // As distâncias já vistas dizem a partir de onde um ponto não entra nas
    // primeiras `orcamento + 1`. Um que se mostre ficar para lá disso não se mede.
    let mut vistas = Vec::<f64>::new();
    let mut corte = None::<heraclitus_manifold::CorteHiperbolico>;
    let c = -heraclitus_manifold::ProductMetric::default().sig.k1;
    let mut trocos = 0;
    let mut de = lo;
    while de < hi {
        let ate = de.saturating_add(ATALHO_VETORIAL_JANELA).min(hi);
        let janela = (ate - de) as usize;
        // Um bit por LSN da janela, para saber quais faltam sem ordenar.
        let mut ha = vec![0u64; janela.div_ceil(64)];
        let (mut vetores, mut repetido) = (0, false);
        let ha_indice = be.resident_vectors(de, ate, &mut |l, p, norma| {
            let i = match l.checked_sub(de) {
                Some(i) if l < ate => i as usize,
                _ => return,
            };
            repetido |= ha[i / 64] & (1 << (i % 64)) != 0;
            ha[i / 64] |= 1 << (i % 64);
            vetores += 1;
            if corte.is_some_and(|c| c.longe_pela_norma(norma) || c.longe(q, &p.hyp, norma)) {
                return;
            }
            let d = chave(eval_dist_point(kind, q, p));
            entradas.push((d, l));
            if kind != DistKind::Hyp {
                return;
            }
            vistas.push(d);
            if vistas.len() > 2 * orcamento + 1 {
                let (_, pior, _) = vistas.select_nth_unstable_by(orcamento, f64::total_cmp);
                corte = Some(heraclitus_manifold::CorteHiperbolico::novo(q, c, *pior));
                vistas.truncate(orcamento + 1);
            }
        })?;
        // Dois vetores para o mesmo LSN: o índice não descreve o log.
        if !ha_indice || repetido || vetores < janela.div_ceil(2) {
            return Ok(Err(Desiste::Indice));
        }
        let mut lacunas: Vec<(Lsn, Lsn)> = Vec::new();
        for (n, palavra) in ha.iter().enumerate() {
            let mut faltam = !palavra;
            while faltam != 0 {
                let l = de + (n * 64) as u64 + u64::from(faltam.trailing_zeros());
                faltam &= faltam - 1;
                match lacunas.last_mut() {
                    _ if l >= ate => break,
                    Some((_, fim)) if *fim == l => *fim = l + 1,
                    _ => lacunas.push((l, l + 1)),
                }
            }
            if trocos + lacunas.len() > ATALHO_VETORIAL_MAX_TROCOS {
                return Ok(Err(Desiste::Indice));
            }
        }
        trocos += lacunas.len();
        for (inicio, fim) in lacunas {
            let mut a = inicio;
            while a < fim {
                let b = a.saturating_add(4096).min(fim);
                for (l, e) in be.scan_range(a, b)? {
                    entradas.push((chave(eval_dist(kind, q, &e)), l));
                }
                a = b;
            }
        }
        ficar_com_as_melhores(&mut entradas);
        de = ate;
    }
    entradas.sort_unstable_by(ordem);
    let mut linhas = Vec::with_capacity(k.min(entradas.len()));
    for (lidas, (d, l)) in entradas.into_iter().enumerate() {
        if linhas.len() >= k {
            break;
        }
        if lidas >= orcamento {
            return Ok(Err(Desiste::Orcamento));
        }
        let Some((lido, e)) = be.read_lsn(l)? else {
            return Ok(Err(Desiste::Indice));
        };
        if lido != l || chave(eval_dist(kind, q, &e)).total_cmp(&d) != std::cmp::Ordering::Equal {
            return Ok(Err(Desiste::Indice));
        }
        if aceita(l, &e) {
            linhas.push((l, e));
        }
    }
    Ok(Ok(linhas))
}

/// Acumula as linhas aceites de um MATCH. Em modo top-k guarda no máximo
/// ~2k candidatos (com a chave e a ordem de chegada) e descarta os piores
/// periodicamente; fora dele é um `Vec` simples. O tecto QUERY_SCAN_CAP conta
/// linhas ACEITES nos dois modos — a mesma regra de antes.
struct Acumulador<'k> {
    topk: Option<(&'k OrderKey, bool, usize)>,
    linhas: Vec<(Lsn, Episode)>,
    chaves: Vec<(ChaveOrdem, usize)>,
    aceites: usize,
}

impl<'k> Acumulador<'k> {
    fn novo(topk: Option<(&'k OrderKey, bool, usize)>) -> Self {
        Self {
            topk,
            linhas: Vec::new(),
            chaves: Vec::new(),
            aceites: 0,
        }
    }

    fn len(&self) -> usize {
        self.linhas.len()
    }

    fn push(&mut self, l: Lsn, e: Episode) -> Result<(), HeraclitusError> {
        if self.aceites == QUERY_SCAN_CAP {
            return Err(HeraclitusError::Query(
                "query materialization limit exceeded; no partial result returned".into(),
            ));
        }
        self.aceites += 1;
        if let Some((key, _, k)) = self.topk {
            self.chaves.push((chave_de(key, l, &e), self.aceites));
            self.linhas.push((l, e));
            if self.linhas.len() >= k.saturating_mul(2).saturating_add(64) {
                self.compactar();
            }
        } else {
            self.linhas.push((l, e));
        }
        Ok(())
    }

    /// Fica só com as `k` melhores, já ordenadas (empate → chegada).
    fn compactar(&mut self) {
        let Some((_, asc, k)) = self.topk else {
            return;
        };
        let chaves = std::mem::take(&mut self.chaves);
        let linhas = std::mem::take(&mut self.linhas);
        let mut idx: Vec<usize> = (0..linhas.len()).collect();
        idx.sort_by(|&a, &b| {
            cmp_chave(&chaves[a].0, &chaves[b].0, asc).then(chaves[a].1.cmp(&chaves[b].1))
        });
        idx.truncate(k);
        let mut slots_l: Vec<Option<(Lsn, Episode)>> = linhas.into_iter().map(Some).collect();
        let mut slots_c: Vec<Option<(ChaveOrdem, usize)>> = chaves.into_iter().map(Some).collect();
        for i in idx {
            if let (Some(l), Some(c)) = (slots_l[i].take(), slots_c[i].take()) {
                self.linhas.push(l);
                self.chaves.push(c);
            }
        }
    }

    fn terminar(mut self) -> Vec<(Lsn, Episode)> {
        if self.topk.is_some() {
            self.compactar();
        }
        self.linhas
    }
}

/// Push a pattern-variable equality (`var = "x"` or `var.field = "x"`) from the
/// WHERE clause down into the graph query. Returns the literal if found.
/// Um `OR` desqualifica o pushdown (correção R1): a igualdade pode valer só
/// num ramo — empurrá-la restringiria o match antes do pós-filtro e perderia
/// linhas dos outros ramos. O `edge_matches` revalida tudo na mesma.
///
/// Auditoria 2026-09-05: essa premissa — «o pós-filtro revalida» — só vale
/// enquanto o pushdown for um SUPERCONJUNTO. A forma NUA de uma variável
/// (`r`, sem `.campo`) resolve, no `eval_edge_operand`, para o id do nó
/// (`a`/`b`) ou para o `edge_id` (`r`) — nunca para o tipo da aresta.
/// Aceitá-la para o slot `"type"` empurrava um `edge_id` como se fosse uma
/// chave de tipo: conjunto DISJUNTO, `match_edges` vazio, e o pós-filtro
/// nunca chegava a ver a linha que teria aceite. Daí o ramo nu valer só para
/// o slot `"id"`, o único em que é semanticamente equivalente.
fn eq_filter(conditions: &[(BoolOp, Condition)], var: &str, field: &str) -> Option<String> {
    if conditions.iter().any(|(op, _)| matches!(op, BoolOp::Or)) {
        return None;
    }
    fn var_lit(a: &Operand, b: &Operand, var: &str, field: &str) -> Option<String> {
        let is_var = match a {
            Operand::Ident(v) => v == var && field == "id",
            Operand::Prop(v, f) => v == var && f == field,
            _ => false,
        };
        match (is_var, b) {
            (true, Operand::Str(s)) => Some(s.clone()),
            _ => None,
        }
    }
    conditions.iter().find_map(|(_, c)| {
        if c.cmp != Cmp::Eq {
            return None;
        }
        var_lit(&c.lhs, &c.rhs, var, field).or_else(|| var_lit(&c.rhs, &c.lhs, var, field))
    })
}

fn is_lsn_operand(op: &Operand) -> bool {
    matches!(op, Operand::Ident(f) if f == "lsn") || matches!(op, Operand::Prop(_, f) if f == "lsn")
}

fn flip_cmp(c: Cmp) -> Cmp {
    match c {
        Cmp::Gt => Cmp::Lt,
        Cmp::Lt => Cmp::Gt,
        Cmp::Ge => Cmp::Le,
        Cmp::Le => Cmp::Ge,
        other => other, // Eq / Ne are symmetric
    }
}

/// Campos servidos diretamente do envelope do evento (não são `attrs`), logo
/// não passam pelo índice de atributos.
fn is_builtin_field(f: &str) -> bool {
    matches!(
        f,
        "lsn" | "id" | "agent_id" | "session_id" | "kind" | "tipo" | "content" | "ts_hlc"
    )
}

/// Se o `WHERE` for conjuntivo e limitar `n.<campo>` por comparações NUMÉRICAS
/// (`>`, `>=`, `<`, `<=`, campo não-builtin), devolve `(campo, min, max)` com
/// bounds `(valor, inclusivo?)` para o índice ordenado resolver (C1.6, padrão
/// Qdrant). `None` ⇒ scan por janela. O pós-filtro `matches` revalida tudo —
/// a correção nunca depende do hint.
/// Um limite numérico: `(valor, inclusivo?)`.
type NumBound = Option<(f64, bool)>;

fn attr_range_hint(conditions: &[(BoolOp, Condition)]) -> Option<(String, NumBound, NumBound)> {
    if conditions.iter().any(|(op, _)| matches!(op, BoolOp::Or)) {
        return None;
    }
    let mut field: Option<String> = None;
    let mut min: Option<(f64, bool)> = None;
    let mut max: Option<(f64, bool)> = None;
    for (_, c) in conditions {
        // Normaliza para a forma `n.<campo> <cmp> <número>`.
        let (f, cmp, n) = match (&c.lhs, &c.rhs) {
            (Operand::Prop(_, f), Operand::Num(n)) => (f, c.cmp, *n),
            (Operand::Num(n), Operand::Prop(_, f)) => (f, flip_cmp(c.cmp), *n),
            _ => continue,
        };
        // O índice de ranges usa f64. Nesta faixa ele não é uma fonte completa
        // para o comparador exato (um inteiro adjacente pode arredondar ao bound).
        if n.abs() >= (1u64 << 53) as f64 {
            return None;
        }
        if is_builtin_field(f) {
            continue;
        }
        // Um único campo por hint: o primeiro com bounds numéricos ganha.
        match &field {
            Some(existing) if existing != f => continue,
            None => field = Some(f.clone()),
            _ => {}
        }
        let tighter_min = |cur: Option<(f64, bool)>, cand: (f64, bool)| match cur {
            Some((v, _)) if v >= cand.0 => cur,
            _ => Some(cand),
        };
        let tighter_max = |cur: Option<(f64, bool)>, cand: (f64, bool)| match cur {
            Some((v, _)) if v <= cand.0 => cur,
            _ => Some(cand),
        };
        match cmp {
            Cmp::Gt => min = tighter_min(min, (n, false)),
            Cmp::Ge => min = tighter_min(min, (n, true)),
            Cmp::Lt => max = tighter_max(max, (n, false)),
            Cmp::Le => max = tighter_max(max, (n, true)),
            _ => {}
        }
    }
    let field = field?;
    if min.is_none() && max.is_none() {
        return None;
    }
    Some((field, min, max))
}

/// Se o `WHERE` for conjuntivo e fixar `n.<campo> = "valor"` (igualdade, valor
/// string, campo não-builtin), devolve `(campo, valor)` para o índice de
/// atributos resolver. `None` ⇒ usar o scan por janela.
fn attr_eq_hint(conditions: &[(BoolOp, Condition)]) -> Option<(String, String)> {
    if conditions.iter().any(|(op, _)| matches!(op, BoolOp::Or)) {
        return None; // um OR partiria a semântica de um único lookup
    }
    for (_, c) in conditions {
        if c.cmp != Cmp::Eq {
            continue;
        }
        let pair = match (&c.lhs, &c.rhs) {
            (Operand::Prop(_, f), Operand::Str(v)) => Some((f.clone(), v.clone())),
            (Operand::Str(v), Operand::Prop(_, f)) => Some((f.clone(), v.clone())),
            _ => None,
        };
        if let Some((f, v)) = pair {
            // `kind`/`tipo` são campos do ENVELOPE, mas desde a v4 do índice de
            // atributos são também indexados como o pseudo-atributo `_kind`
            // (`heraclitus-index-attr`). Traduzir aqui é o que transforma
            // `MATCH (n:Contrato)` — o predicado mais usado da camada de grafo
            // — de um varrimento do log numa consulta de índice.
            //
            // Sem isto, medido a 2026-08-19 sobre 10 093 244 eventos reais:
            // 7m27s para achar 13 891 nós de um kind, e o edge-builder nunca
            // terminava. O pós-filtro `matches` revalida na mesma, portanto a
            // correção não depende deste atalho — só o custo depende.
            if let Some(chave) = pseudo_atributo_de(&f) {
                return Some((chave.to_string(), v));
            }
            if !is_builtin_field(&f) {
                return Some((f, v));
            }
        }
    }
    None
}

/// Campos do envelope que este planner resolve pelo índice de atributos, sob
/// uma chave reservada.
///
/// **Só `kind`/`tipo`.** O `agent_id` também está indexado (como `_agent`,
/// desde a v3), mas já tem um caminho próprio e testado por *zone maps*
/// (`agent_eq_hint` + `skip_scan`), que salta segmentos inteiros pelos min/max
/// gravados. Encaminhá-lo para cá desligava esse caminho — o
/// `spec028_zone_maps_are_registered_and_reused_across_queries` apanhou-o de
/// imediato, porque deixavam de ser registados artefactos.
///
/// Trocar um por outro pode até compensar, mas é uma decisão que precisa de
/// medição própria; não é um efeito lateral de indexar o `kind`.
fn pseudo_atributo_de(campo: &str) -> Option<&'static str> {
    match campo {
        "kind" | "tipo" => Some("_kind"),
        _ => None,
    }
}

/// Like [`attr_eq_hint`] but for zone-mapped builtin fields (`agent_id`,
/// `session_id`): extracts `(field, value)` from a conjunctive `WHERE
/// <field> = "v"` so the planner can push it down to the zone-map skip scan
/// (`scan_builtin_eq`). An `OR` disqualifies it.
fn builtin_skip_hint(conditions: &[(BoolOp, Condition)]) -> Option<(String, String)> {
    if conditions.iter().any(|(op, _)| matches!(op, BoolOp::Or)) {
        return None;
    }
    for (_, c) in conditions {
        if c.cmp != Cmp::Eq {
            continue;
        }
        let pair = match (&c.lhs, &c.rhs) {
            (Operand::Prop(_, f), Operand::Str(v)) => Some((f.as_str(), v.clone())),
            (Operand::Str(v), Operand::Prop(_, f)) => Some((f.as_str(), v.clone())),
            _ => None,
        };
        if let Some((f, v)) = pair {
            if f == "agent_id" || f == "session_id" {
                return Some((f.to_string(), v));
            }
        }
    }
    None
}

/// O caminho de acesso que o `ScanFilter` prefere, decidido SÓ pelo `WHERE` e
/// pelo rótulo do padrão.
///
/// Auditoria 2026-09-05: esta decisão vivia em dois sítios com regras
/// diferentes — o executor tinha a cascata completa e o `explain_with_backend`
/// só conhecia o skip-scan, pelo que o EXPLAIN descrevia (e sondava) um plano
/// que a query não ia usar. Uma função, dois consumidores: não podem voltar a
/// divergir.
enum CaminhoAcesso {
    /// Índice de atributos por igualdade (inclui o pseudo-atributo `_kind`).
    AttrEq(String, String),
    /// Índice ordenado, por range numérico.
    AttrRange(String, NumBound, NumBound),
    /// Skip-scan por zone maps num builtin (`agent_id`/`session_id`).
    BuiltinSkip(String, String),
    /// Sem hint no WHERE, mas o padrão tem rótulo: `_kind` no índice.
    RotuloKind(String),
    /// Varrimento da janela de LSNs, capado.
    Janela,
}

fn caminho_de_acesso(conditions: &[(BoolOp, Condition)], label: Option<&str>) -> CaminhoAcesso {
    if let Some((campo, valor)) = attr_eq_hint(conditions) {
        return CaminhoAcesso::AttrEq(campo, valor);
    }
    if let Some((campo, min, max)) = attr_range_hint(conditions) {
        return CaminhoAcesso::AttrRange(campo, min, max);
    }
    if let Some((campo, valor)) = builtin_skip_hint(conditions) {
        return CaminhoAcesso::BuiltinSkip(campo, valor);
    }
    match label {
        Some(rotulo) => CaminhoAcesso::RotuloKind(rotulo.to_string()),
        None => CaminhoAcesso::Janela,
    }
}

/// Derive the LSN scan window `[lo, hi)` from the `WHERE` clause and the `AS OF`
/// bound, so `MATCH` pushes a time filter down to a pruned, capped scan
/// (§query guard). Only conjunctive (`AND`) numeric `n.lsn` comparisons are
/// pushed; anything with an `OR` (or no lsn bound) falls back to the full
/// `[0, bound)` window — still capped by the backend. The post-scan `matches`
/// re-checks every condition, so a too-wide window can never return wrong rows;
/// only a *too-narrow* window would, which is why the rules below are exact.
fn lsn_window(conditions: &[(BoolOp, Condition)], bound: Option<Lsn>) -> (Lsn, Lsn) {
    let mut lo: Lsn = 0;
    let mut hi: Lsn = bound.unwrap_or(u64::MAX);
    if conditions.iter().any(|(op, _)| matches!(op, BoolOp::Or)) {
        return (lo, hi);
    }
    for (_, c) in conditions {
        let (cmp, n) = if is_lsn_operand(&c.lhs) {
            match &c.rhs {
                Operand::Num(n) => (c.cmp, *n),
                _ => continue,
            }
        } else if is_lsn_operand(&c.rhs) {
            match &c.lhs {
                Operand::Num(n) => (flip_cmp(c.cmp), *n),
                _ => continue,
            }
        } else {
            continue;
        };
        // Only push down exactly represented non-negative integer bounds.
        // Fractional, negative and large f64 values must be evaluated by the
        // normal comparator, not truncated/clamped into a narrower window.
        if !n.is_finite() || n < 0.0 || n.fract() != 0.0 || n >= (1u64 << 53) as f64 {
            continue;
        }
        let n = n as u64;
        match cmp {
            Cmp::Ge => lo = lo.max(n),
            Cmp::Gt => lo = lo.max(n.saturating_add(1)),
            Cmp::Le => hi = hi.min(n.saturating_add(1)),
            Cmp::Lt => hi = hi.min(n),
            Cmp::Eq => {
                lo = lo.max(n);
                hi = hi.min(n.saturating_add(1));
            }
            Cmp::Ne => {}
        }
    }
    if lo >= hi {
        (lo, lo) // empty window
    } else {
        (lo, hi)
    }
}

fn project_edge(
    r: &EdgeRow,
    returns: &[RetItem],
    from_var: &str,
    to_var: &str,
    rel_var: &str,
) -> Json {
    // Star (or an empty RETURN) yields the whole edge.
    if returns.is_empty() || returns.iter().any(|i| matches!(i, RetItem::Star)) {
        return json!({
            "from": r.from, "to": r.to,
            "edge_id": r.edge_id, "etype": r.etype, "belief": r.belief,
        });
    }
    let mut obj = serde_json::Map::new();
    for item in returns {
        match item {
            RetItem::Star => {}
            RetItem::Ident(v) => {
                let val = if v == from_var {
                    json!(r.from)
                } else if v == to_var {
                    json!(r.to)
                } else if v == rel_var {
                    json!(r.edge_id)
                } else {
                    Json::Null
                };
                obj.insert(v.clone(), val);
            }
            RetItem::Prop(v, f) => {
                let val = if v == rel_var {
                    match f.as_str() {
                        "type" => json!(r.etype),
                        "belief" => json!(r.belief),
                        "id" => json!(r.edge_id),
                        _ => Json::Null,
                    }
                } else if v == from_var && f == "id" {
                    json!(r.from)
                } else if v == to_var && f == "id" {
                    json!(r.to)
                } else {
                    Json::Null
                };
                obj.insert(format!("{v}.{f}"), val);
            }
        }
    }
    Json::Object(obj)
}

fn project_node(lsn: Lsn, e: &Episode, returns: &[RetItem], var: &str) -> Json {
    if returns.is_empty() || returns.iter().any(|i| matches!(i, RetItem::Star)) {
        return episode_to_json(lsn, e);
    }
    if returns.len() == 1 && matches!(&returns[0], RetItem::Ident(v) if v == var) {
        return episode_to_json(lsn, e);
    }

    let mut obj = serde_json::Map::new();
    for item in returns {
        match item {
            RetItem::Star => {}
            RetItem::Ident(v) => {
                let value = if v == var {
                    episode_to_json(lsn, e)
                } else {
                    Json::Null
                };
                obj.insert(v.clone(), value);
            }
            RetItem::Prop(v, field) => {
                let value = if v == var {
                    field_of(lsn, e, field).unwrap_or(Json::Null)
                } else {
                    Json::Null
                };
                obj.insert(format!("{v}.{field}"), value);
            }
        }
    }
    Json::Object(obj)
}

pub fn execute(plan: &Plan, be: &dyn QueryBackend) -> Result<Json, HeraclitusError> {
    match plan {
        Plan::ScanFilter {
            var,
            label,
            conditions,
            valid_at,
            as_of,
            order_by,
            returns,
            limit,
        } => {
            let valid_at = validade(valid_at, be);
            let head = be.head()?;
            let bound = Some(resolve_as_of(as_of, be)?.unwrap_or(head).min(head));
            // ÍNDICE SECUNDÁRIO: se o WHERE (tudo AND) fixa `n.<campo> = "v"` num
            // campo não-builtin, resolve pelo índice de atributos (global,
            // O(postings)) em vez de varrer a janela capada. O pós-filtro
            // `matches` revalida tudo, por isso a correção nunca depende disto.
            // Auditoria 2026-09-05: o índice devolve LSNs, NÃO episódios. A
            // hidratação (uma leitura do log por LSN) fica aqui, e pára ao
            // encher o LIMIT — antes, `attr_lookup` lia do disco TODOS os
            // episódios do posting (até QUERY_SCAN_CAP = 250 000) para um
            // `LIMIT 10`; sobre os 9 M de episódios da carga do governo, 9 GB
            // de RAM e minutos, para devolver 5 linhas.
            enum Fonte {
                Lsns(Vec<Lsn>),
                Linhas(Vec<(Lsn, Episode)>),
                /// Posting paginado (auditoria 2027-01-01 #3): com tecto, o
                /// planner pede páginas ao índice em vez de materializar o
                /// posting inteiro para devolver `LIMIT 5`.
                AttrPagina {
                    field: String,
                    value: String,
                    primeira: Vec<Lsn>,
                },
            }
            // LIMIT empurrado para a hidratação: sem ORDER BY — ou com
            // `ORDER BY n.lsn`, que é a ordem natural dos LSNs — pára-se ao
            // encher o LIMIT. Com outro ORDER BY é preciso o conjunto inteiro,
            // capado como sempre. O pós-filtro `aceita` corre ANTES de contar,
            // por isso o corte é sempre sobre linhas que passam. Calculado
            // antes da fonte: é o tecto que decide se o posting pagina.
            let (tecto, inverter) = match (order_by, limit) {
                (None, Some(k)) => (Some(*k as usize), false),
                (Some((OrderKey::Field(f), asc)), Some(k)) if f == "lsn" => {
                    (Some(*k as usize), !*asc)
                }
                _ => (None, false),
            };
            let (lo_janela, hi_janela) = lsn_window(conditions, bound);
            // A PREFERÊNCIA está em `caminho_de_acesso` — a mesma função que o
            // EXPLAIN lê, para os dois não voltarem a divergir (auditoria
            // 2026-09-05). A cascata DINÂMICA fica aqui e não muda: um caminho
            // que dispare mas devolva `None` recua na mesma para o rótulo (a
            // seguir) e daí para a janela.
            let fonte: Option<Fonte> = match caminho_de_acesso(conditions, label.as_deref()) {
                CaminhoAcesso::AttrEq(field, value) => {
                    if tecto.is_some() && !inverter {
                        // A janela `n.lsn >= lo` entra como `depois_de`: nem
                        // o prefixo fora da janela é descodificado. `None`
                        // recua como sempre (rótulo, depois janela).
                        match be.attr_lookup_lsns_pagina(
                            &field,
                            &value,
                            bound,
                            lo_janela.checked_sub(1),
                            PAGINA_POSTING,
                        )? {
                            Some(primeira) => Some(Fonte::AttrPagina {
                                field,
                                value,
                                primeira,
                            }),
                            None => None,
                        }
                    } else {
                        be.attr_lookup_lsns(&field, &value, bound)?.map(Fonte::Lsns)
                    }
                }
                // ÍNDICE ORDENADO (C1.6): WHERE n.<campo> >/< número resolve
                // pelo range do índice de atributos em vez do scan.
                CaminhoAcesso::AttrRange(field, min, max) => be
                    .attr_range_lookup_lsns(&field, min, max, bound)?
                    .map(Fonte::Lsns),
                // SPEC-010 skip-I/O: WHERE agent_id/session_id = "v" salta
                // segmentos selados cujo zone map não contém o valor
                // (scan_builtin_eq). São builtins (fora do índice de
                // atributos); o pós-filtro `matches` revalida o exato.
                // Antes do skip-scan, um índice completo do builtin, se o
                // backend o tiver: com o valor em todos os segmentos (4 096
                // agentes no soak de 20/10/2026) os zone maps não saltam nada
                // e o skip-scan lia a janela inteira para um `LIMIT 10`.
                CaminhoAcesso::BuiltinSkip(field, value) => {
                    match be.builtin_eq_lsns(&field, &value, bound)? {
                        Some(lsns) => Some(Fonte::Lsns(lsns)),
                        None => be
                            .scan_builtin_eq(&field, &value, bound)?
                            .map(|result| Fonte::Linhas(result.rows)),
                    }
                }
                // O rótulo é resolvido logo a seguir, no mesmo recuo que já
                // apanha os hints que devolveram `None`.
                CaminhoAcesso::RotuloKind(_) | CaminhoAcesso::Janela => None,
            };
            // ROTULO -> INDICE `_kind`. `MATCH (n:Despesas)` — a forma canonica
            // de Cypher — so era aplicado como POS-FILTRO sobre o varrimento
            // capado (QUERY_SCAN_CAP): o `attr_eq_hint` so ve o WHERE, e o
            // rotulo do padrao nunca chegava ao indice `_kind`, apesar de o
            // indice o guardar. Medido sobre 8 968 663 episodios reais do
            // Portal da Transparencia: `MATCH (n:Despesas) RETURN n LIMIT 5`
            // devolvia 0 linhas — os episodios existem, mas vivem todos para
            // la dos primeiros 250 000 LSN. Resposta errada, em silencio.
            //
            // Usa-se o indice so quando devolve ALGO: o indice e exacto e o
            // pos-filtro e insensivel a capitalizacao, portanto um rotulo com
            // capitalizacao diferente (ou um kind ausente) recua para o
            // varrimento de hoje — sem regressao — em vez de tomar `Some(vazio)`
            // como resposta final, que e a classe do bug critico ja corrigido.
            let fonte = match (fonte, label.as_deref()) {
                (None, Some(rotulo)) => be.kind_lookup_lsns(rotulo, bound)?.map(Fonte::Lsns),
                (outra, _) => outra,
            };
            let aceita = |l: Lsn, e: &Episode| -> bool {
                label
                    .as_ref()
                    .map(|rotulo| kind_label(&e.kind).eq_ignore_ascii_case(rotulo))
                    .unwrap_or(true)
                    && valid_at.is_none_or(|t| valid_at_matches(e, t))
                    && matches(conditions, l, e)
            };
            // TOP-K (auditoria GPT-SOL §5 / 2026-09-08, conferida em
            // 2026-10-02): com `ORDER BY <campo> LIMIT k` (campo que não seja
            // o LSN) materializavam-se até QUERY_SCAN_CAP = 250 000 episódios
            // inteiros para ordenar e devolver `k`. O acumulador guarda no
            // máximo ~2k candidatos e vai descartando os piores; a chave de
            // ordenação é calculada UMA vez por linha (antes, `field_of` era
            // recalculado dentro do comparador, O(n log n) vezes). Empates
            // desfazem-se pela ordem de chegada — exactamente o que a ordenação
            // estável fazia — e o tecto de linhas aceites mantém-se, para a
            // latência do pior caso não mudar.
            let ordem = order_by.as_ref().map(|(key, asc)| (key, *asc));
            let topk = match (ordem, limit, tecto) {
                (Some(o), Some(k), None) => Some((o.0, o.1, *k as usize)),
                _ => None,
            };
            let mut acc = Acumulador::novo(topk);
            match fonte {
                Some(Fonte::Lsns(mut lsns)) => {
                    // `n.lsn` no WHERE limita a lista antes de se ler o log: sem
                    // isto, `WHERE n.lsn >= 5000 LIMIT 300` lia os 5000 primeiros
                    // só para os deitar fora no pós-filtro.
                    lsns.retain(|l| (lo_janela..hi_janela).contains(l));
                    if inverter {
                        lsns.reverse();
                    }
                    for l in lsns {
                        if tecto.is_some_and(|k| acc.len() >= k) {
                            break;
                        }
                        if let Some((l, e)) = be.read_lsn(l)? {
                            if aceita(l, &e) {
                                acc.push(l, e)?;
                            }
                        }
                    }
                }
                Some(Fonte::AttrPagina {
                    field,
                    value,
                    primeira,
                }) => {
                    // Página a página, pós-filtrando cada uma, até encher o
                    // tecto ou esgotar o posting (página curta/vazia). O
                    // posting inteiro nunca existe em memória.
                    let mut pagina = primeira;
                    'paginas: loop {
                        let curta = pagina.len() < PAGINA_POSTING;
                        let ultimo = pagina.last().copied();
                        for l in pagina {
                            if l >= hi_janela {
                                break 'paginas;
                            }
                            if tecto.is_some_and(|k| acc.len() >= k) {
                                break 'paginas;
                            }
                            if let Some((l, e)) = be.read_lsn(l)? {
                                if aceita(l, &e) {
                                    acc.push(l, e)?;
                                }
                            }
                        }
                        if curta || tecto.is_some_and(|k| acc.len() >= k) {
                            break;
                        }
                        let Some(depois_de) = ultimo else { break };
                        pagina = be
                            .attr_lookup_lsns_pagina(
                                &field,
                                &value,
                                bound,
                                Some(depois_de),
                                PAGINA_POSTING,
                            )?
                            .ok_or_else(|| {
                                HeraclitusError::Query(
                                    "o índice de atributos deixou de responder a meio da paginação do posting"
                                        .into(),
                                )
                            })?;
                        if pagina.is_empty() {
                            break;
                        }
                    }
                }
                Some(Fonte::Linhas(linhas)) => {
                    for (l, e) in crate::backend::complete_query_rows(
                        linhas.into_iter().filter(|(l, e)| aceita(*l, e)).collect(),
                    )? {
                        acc.push(l, e)?;
                    }
                }
                None => {
                    // Page by LSN ranges, not by returned row count (shredded
                    // records leave holes). Every range has at most 4096 LSNs.
                    let (mut lo, mut hi) = (lo_janela, hi_janela);
                    // `ORDER BY DIST_*(...) ASC LIMIT k`: o mesmo top-k a partir
                    // dos vetores residentes, quando o backend os tem (ver
                    // `topk_por_vetores_residentes`). Se responder, não há
                    // páginas a varrer.
                    if let Some((OrderKey::Dist(kind, q), true, k)) = topk {
                        if let Some(linhas) =
                            topk_por_vetores_residentes(be, *kind, q, k, lo, hi, &aceita)?
                        {
                            for (l, e) in linhas {
                                acc.push(l, e)?;
                            }
                            lo = hi;
                        }
                    }
                    'pages: while lo < hi {
                        if tecto.is_some_and(|k| acc.len() >= k) {
                            break;
                        }
                        let (start, end) = if inverter {
                            (hi.saturating_sub(4096).max(lo), hi)
                        } else {
                            (lo, lo.saturating_add(4096).min(hi))
                        };
                        let mut page = be.scan_range(start, end)?;
                        page.sort_by_key(|(lsn, _)| *lsn);
                        if inverter {
                            page.reverse();
                        }
                        for (lsn, episode) in page {
                            if aceita(lsn, &episode) {
                                acc.push(lsn, episode)?;
                                if tecto.is_some_and(|k| acc.len() >= k) {
                                    break 'pages;
                                }
                            }
                        }
                        if inverter {
                            hi = start;
                        } else {
                            lo = end;
                        }
                    }
                }
            }
            let mut rows = acc.terminar();
            // Sem top-k mas com ORDER BY (sem LIMIT): ordenação estável com a
            // chave calculada uma vez por linha.
            if topk.is_none() {
                if let Some((key, asc)) = ordem {
                    rows = ordenar_por_chave(rows, key, asc, usize::MAX);
                }
            }
            if let Some(l) = limit {
                rows.truncate(*l as usize);
            }
            Ok(Json::Array(
                rows.iter()
                    .map(|(l, e)| project_node(*l, e, returns, var))
                    .collect(),
            ))
        }
        Plan::Recall { text, k, as_of } => {
            let hits = be.recall(text, *k as usize, resolve_as_of(as_of, be)?)?;
            Ok(Json::Array(
                hits.iter()
                    .map(|(l, e, score)| {
                        let mut j = episode_to_json(*l, e);
                        j["score"] = json!(score);
                        j
                    })
                    .collect(),
            ))
        }
        Plan::Nearest { vector, k, as_of } => {
            let hits = be.nearest(vector, *k as usize, resolve_as_of(as_of, be)?)?;
            Ok(Json::Array(
                hits.iter()
                    .map(|(l, e, dist)| {
                        let mut j = episode_to_json(*l, e);
                        j["dist"] = json!(dist);
                        j
                    })
                    .collect(),
            ))
        }
        Plan::Provenance { id } => {
            let parents = be.provenance(id)?;
            Ok(Json::Array(parents.into_iter().map(|p| json!(p)).collect()))
        }
        Plan::GraphMatch {
            from_var,
            from_label,
            to_var,
            to_label,
            rel_var,
            rel_type,
            conditions,
            valid_at,
            as_of,
            order_by,
            returns,
            limit,
        } => {
            // Auditoria 2026-09-05: um rótulo num extremo do padrão era aceite
            // pela gramática e ignorado em silêncio — `MATCH (a:Pessoa)-[r]->
            // (b:Empresa)` devolvia exactamente as mesmas linhas que
            // `MATCH (a)-[r]->(b)`, mesmo com rótulos que não existem em
            // episódio nenhum, e o LIMIT cortava N linhas de um conjunto já
            // contaminado. Não se corrige filtrando: os extremos de uma aresta
            // são ids de ENTIDADE (`temporal.rs`: `pub type EntityId = String`,
            // arestas entre entidades nomeadas), não ids de episódio, e não
            // têm kind — o que `:Pessoa` significaria aqui continua por
            // definir (docs/AUDITORIA-2026-09-05.md, "Vaga 3 — em aberto").
            // Enquanto não estiver definido, errar alto é a única resposta
            // honesta; responder errado em silêncio não é.
            if let Some(rotulo) = from_label.as_deref().or(to_label.as_deref()) {
                return Err(HeraclitusError::Query(format!(
                    "rótulo de nó (:{rotulo}) não é suportado num padrão de relação: \
                     os extremos de uma aresta são ids de entidade, sem kind — \
                     filtre por rótulo num padrão de nó, `MATCH (n:{rotulo})`"
                )));
            }
            let valid_at = validade(valid_at, be);
            let bound = resolve_as_of(as_of, be)?;
            // Pattern variables constrained in WHERE become graph filters; the
            // inline `[r:type]` label is the default edge type (a WHERE
            // `r.type = ...` overrides it).
            let src = eq_filter(conditions, from_var, "id");
            let dst = eq_filter(conditions, to_var, "id");
            let etype = rel_type
                .clone()
                .or_else(|| eq_filter(conditions, rel_var, "type"));
            let rows = be.match_edges(src.as_deref(), etype.as_deref(), dst.as_deref(), bound)?;
            let mut kept: Vec<&EdgeRow> = rows
                .iter()
                // Bi-temporal em ARESTAS (V2.4): VALID AT filtra pelo valid
                // time do mundo herdado do episódio que assertou a aresta.
                .filter(|r| {
                    valid_at.is_none_or(|t| {
                        r.world_valid_from.is_none_or(|from| from <= t)
                            && r.world_valid_to.is_none_or(|to| t < to)
                    })
                })
                // Correção R1: pós-filtro que revalida TODAS as condições do
                // WHERE contra a aresta (o pushdown src/dst/etype é só um hint;
                // antes, condições não-empurráveis eram ignoradas em silêncio).
                .filter(|r| edge_matches(conditions, r, from_var, to_var, rel_var))
                .collect();
            // O MESMO tecto do padrão de nó (conferência de 2026-10-02): o
            // padrão de relação ordenava e projectava TODAS as arestas sem
            // limite. Conta-se como no nó — linhas que PASSAM os filtros, e
            // sem ORDER BY o LIMIT corta antes (revisão de 2026-10-03: contar
            // os candidatos antes do WHERE fazia falhar consultas que só
            // devolvem poucas linhas num grafo com mais de 250 000 arestas).
            if order_by.is_none() {
                if let Some(l) = limit {
                    kept.truncate(*l as usize);
                }
            }
            if kept.len() > QUERY_SCAN_CAP {
                return Err(HeraclitusError::Query(format!(
                    "padrão de relação com {} arestas que passam o filtro excede \
                     {QUERY_SCAN_CAP}; restrinja a consulta ou use LIMIT (nenhum resultado \
                     parcial devolvido)",
                    kept.len()
                )));
            }
            // Auditoria 2026-09-05: ORDER BY ANTES do LIMIT — com 5 000 arestas
            // e `ORDER BY r.belief DESC LIMIT 10`, o planner devolvia as 10
            // primeiras na ordem do BTreeMap (lexicográfica do edge id) como se
            // fossem as de maior belief. O padrão de nó ordenava; o de relação
            // não — e o utilizador não tinha como suspeitar da assimetria.
            if let Some((key, asc)) = order_by {
                match key {
                    OrderKey::Field(field) => {
                        // Validar o campo UMA vez antes de ordenar: um campo que
                        // não existe numa aresta é erro do utilizador, não `Null`
                        // a ir para o fim em silêncio (o conjunto é fechado).
                        edge_order_field(field)?;
                        kept.sort_by(|a, b| {
                            let ord =
                                cmp_order(&edge_order_value(a, field), &edge_order_value(b, field));
                            if *asc {
                                ord
                            } else {
                                ord.reverse()
                            }
                        });
                    }
                    OrderKey::Dist(..) => {
                        return Err(HeraclitusError::Query(
                            "ORDER BY DIST não é suportado num padrão de relação: \
                             uma aresta não tem embedding"
                                .into(),
                        ));
                    }
                }
            }
            if let Some(l) = limit {
                kept.truncate(*l as usize);
            }
            Ok(Json::Array(
                kept.iter()
                    .map(|r| project_edge(r, returns, from_var, to_var, rel_var))
                    .collect(),
            ))
        }
        Plan::Neighbors { node, etype, as_of } => {
            let bound = resolve_as_of(as_of, be)?;
            let rows = be.neighbors(node, etype.as_deref(), bound, 0.0)?;
            Ok(Json::Array(
                rows.into_iter()
                    .map(|n| {
                        json!({
                            "edge_id": n.edge_id,
                            "to": n.to,
                            "etype": n.etype,
                            "belief": n.belief,
                            "weight": n.weight,
                            "lsn": n.lsn,
                        })
                    })
                    .collect(),
            ))
        }
        Plan::Traverse {
            start,
            max_depth,
            as_of,
        } => {
            let bound = resolve_as_of(as_of, be)?;
            let rows = be.traverse(start, *max_depth as usize, bound, 0.0)?;
            Ok(Json::Array(
                rows.into_iter()
                    .map(|(node, depth)| json!({ "node": node, "depth": depth }))
                    .collect(),
            ))
        }
        Plan::Fuse {
            text,
            vector,
            node,
            k,
            as_of,
        } => {
            let bound = resolve_as_of(as_of, be)?;
            let hits = be.find_fused(
                text,
                vector,
                node,
                FusionWeights::default(),
                *k as usize,
                bound,
            )?;
            Ok(Json::Array(
                hits.into_iter()
                    .map(|h| {
                        json!({
                            "id": h.id,
                            "lsn": h.lsn,
                            "score": h.score,
                            "graph_score": h.input.graph_score,
                            "vector_score": h.input.vector_score,
                            "text_score": h.input.text_score,
                        })
                    })
                    .collect(),
            ))
        }
        Plan::Resolve { key, as_of } => {
            let bound = resolve_as_of(as_of, be)?;
            let entity = be.resolve_entity(key, bound)?;
            Ok(json!({ "key": key, "entity_id": entity }))
        }
        Plan::Cluster { entity, as_of } => {
            let bound = resolve_as_of(as_of, be)?;
            let keys = be.entity_cluster(entity, bound)?;
            Ok(Json::Array(keys.into_iter().map(|k| json!(k)).collect()))
        }
        Plan::Community {
            node,
            leiden,
            as_of,
        } => {
            let bound = resolve_as_of(as_of, be)?;
            let result = if *leiden {
                be.community_leiden(node, bound)?
            } else {
                be.community(node, bound)?
            };
            match result {
                None => Ok(Json::Null),
                Some(c) => Ok(json!({
                    "node": c.node,
                    "community": c.community,
                    "members": c.members,
                })),
            }
        }
        Plan::Metrics { node, as_of } => {
            let bound = resolve_as_of(as_of, be)?;
            match be.node_metrics(node, bound)? {
                None => Ok(Json::Null),
                Some(m) => Ok(json!({
                    "node": m.node,
                    "community": m.community,
                    "degree": m.degree,
                    "centrality": m.centrality,
                    "anomaly_score": m.anomaly_score,
                })),
            }
        }
        Plan::Simulate {
            op,
            from,
            to,
            etype,
            then,
        } => {
            // Sobrepõe o contrafactual numa cópia do grafo; o grafo base e o
            // log nunca são tocados (divergência isolada). `be.graph()` — e não
            // um replay do log — para que um SIMULATE aninhado veja a mutação
            // do SIMULATE exterior (o VirtualBackend devolve o overlay).
            let base = be.graph()?;
            let virt = materialize_virtual(&base, *op, from, to, etype);
            // Auditoria recursiva 2026-10-03, iteração 2: libertar a cópia base
            // antes da recursão — senão cada nível aninhado retinha DUAS cópias
            // completas do grafo até ao fim da execução.
            drop(base);
            let vb = VirtualBackend::new(be, virt);
            execute(then, &vb)
        }
        Plan::Adapt { as_of } => {
            let bound = resolve_as_of(as_of, be)?;
            let r = be.adapt(bound)?;
            let eval = |e: &heraclitus_index_graph::adaptive::PolicyEval| {
                json!({
                    "threshold": e.threshold,
                    "precision": e.precision,
                    "recall": e.recall,
                    "f1": e.f1,
                })
            };
            Ok(json!({
                "rule": r.rule,
                "samples": r.samples,
                "learned_threshold": r.learned_threshold,
                "default": eval(&r.default),
                "adapted": eval(&r.adapted),
            }))
        }
        Plan::Decide { as_of } => {
            let bound = resolve_as_of(as_of, be)?;
            let report = be.decide(DecisionPolicy::default(), bound)?;
            Ok(json!({
                "fired": report.fired.into_iter().map(|a| json!({
                    "action_id": a.action_id,
                    "rule": a.rule,
                    "subject": a.subject,
                    "reason": a.reason,
                    "lsn": a.lsn,
                })).collect::<Vec<_>>(),
                "skipped": report.skipped,
            }))
        }
        Plan::Why {
            target,
            max_depth,
            until,
            valid_at,
            as_of,
        } => {
            let bound = resolve_as_of(as_of, be)?;
            let valida = validade(valid_at, be);
            let causas = |profundidade| {
                be.causal_parents(target, profundidade, bound, &|e| {
                    valida.is_none_or(|t| valid_at_matches(e, t)) || e.id.to_string() == *target
                })
            };
            // SPEC-014: `UNTIL "cause"` → minimal causal chain (shortest path in
            // the parent DAG) instead of the ancestor trace.
            if let Some(cause) = until {
                let chain = trace_minimal_chain(&causas(usize::MAX)?, target, cause);
                return Ok(json!({
                    "target": target,
                    "cause": cause,
                    "minimal_chain": chain,
                    "linked": !chain.is_empty(),
                }));
            }
            let profundidade = max_depth.unwrap_or(64) as usize;
            let trace = trace_causes(&causas(profundidade)?, target, profundidade);
            Ok(json!({
                "target": trace.target,
                "roots": trace.roots,
                "steps": trace.steps.into_iter().map(|s| json!({
                    "id": s.id,
                    "depth": s.depth,
                    "causes": s.causes,
                })).collect::<Vec<_>>(),
            }))
        }
        Plan::History {
            valor,
            atributo,
            valid_at,
            as_of,
            proof,
        } => {
            let bound = resolve_as_of(as_of, be)?;
            historico(be, atributo, valor, validade(valid_at, be), bound, *proof)
        }
        Plan::Hypotheses {
            from,
            to,
            etype,
            as_of,
        } => {
            let bound = resolve_as_of(as_of, be)?;
            match be.edge_hypotheses(from, to, etype, bound)? {
                None => Ok(Json::Null),
                Some(h) => Ok(json!({
                    "edge_id": h.edge_id,
                    "alive": h.alive,
                    "belief": h.belief,
                    "hypotheses": h.versions.into_iter().map(|v| json!({
                        "hypothesis_id": v.hypothesis_id,
                        "confidence": v.confidence,
                        "polarity": v.polarity,
                        "source": v.source,
                    })).collect::<Vec<_>>(),
                })),
            }
        }
        Plan::Append { label, props } => {
            // Auditoria recursiva 2027-01-01 (extra): `CREATE (n:Action
            // {action_id: ...})` forjava uma ação do DECIDE e envenenava o
            // conjunto de idempotência dele para sempre (log imutável).
            // Ações nascem só do DECIDE, pelo `append` interno do backend.
            if label
                .as_deref()
                .is_some_and(|l| l.eq_ignore_ascii_case("action"))
            {
                return Err(HeraclitusError::Query(
                    "CREATE :Action é reservado ao DECIDE; ações não se criam à mão".into(),
                ));
            }
            let lsn = be.append(label.as_deref(), props)?;
            Ok(json!({ "lsn": lsn }))
        }
    }
}

#[cfg(test)]
mod testes_rotulo_indice {
    //! `MATCH (n:Kind)` tem de chegar ao indice `_kind`. Aqui o indice e o
    //! varrimento DIVERGEM de proposito: o conteudo devolvido denuncia o
    //! caminho que o planner tomou.
    use super::*;
    use crate::backend::*;
    use heraclitus_core::{Episode, EventKind};
    use heraclitus_index_graph::temporal::TemporalGraph;

    fn ep(kind: &str, conteudo: &str) -> (Lsn, Episode) {
        (
            1,
            Episode::new(
                "a",
                EventKind::Custom(kind.into()),
                conteudo.as_bytes().to_vec(),
            ),
        )
    }

    #[derive(Default)]
    struct Divergente {
        /// Auditoria 2026-09-05: quantas vezes o zone-map skip-scan foi
        /// SONDADO. Um EXPLAIN que anuncia o indice de atributos nao pode
        /// pagar (nem poluir a EMA com) um caminho que nao vai ser usado.
        sondas: std::cell::Cell<u32>,
    }

    impl QueryBackend for Divergente {
        fn kind_lookup_lsns(
            &self,
            label: &str,
            as_of: Option<Lsn>,
        ) -> Result<Option<Vec<Lsn>>, HeraclitusError> {
            if label == "Despesas" {
                self.attr_lookup_lsns("_kind", label, as_of)
            } else {
                Ok(None)
            }
        }
        fn head(&self) -> Result<Lsn, HeraclitusError> {
            Ok(10)
        }
        fn scan(&self, _as_of: Option<Lsn>) -> Result<Vec<(Lsn, Episode)>, HeraclitusError> {
            self.scan_range(0, 10)
        }
        /// O varrimento so conhece "via-scan".
        fn scan_range(&self, _from: Lsn, _to: Lsn) -> Result<Vec<(Lsn, Episode)>, HeraclitusError> {
            Ok(vec![ep("Despesas", "via-scan"), ep("Outro", "ruido")])
        }
        /// A hidratacao de um LSN vindo do indice devolve o episodio do indice.
        fn read_lsn(&self, lsn: Lsn) -> Result<Option<(Lsn, Episode)>, HeraclitusError> {
            Ok((lsn == 1).then(|| ep("Despesas", "via-indice")))
        }
        /// O indice `_kind` so conhece "via-indice" — e so para o rotulo exacto.
        fn attr_lookup(
            &self,
            field: &str,
            value: &str,
            _as_of: Option<Lsn>,
        ) -> Result<Option<Vec<(Lsn, Episode)>>, HeraclitusError> {
            Ok(Some(if field == "_kind" && value == "Despesas" {
                vec![ep("Despesas", "via-indice")]
            } else {
                vec![] // indexavel mas ausente — como o Engine faz
            }))
        }
        /// O skip-scan por zone maps CONTA as sondas e devolve o seu proprio
        /// episodio: quem o tomar denuncia-se pelo conteudo.
        fn scan_builtin_eq(
            &self,
            _field: &str,
            _value: &str,
            _as_of: Option<Lsn>,
        ) -> Result<Option<PrunedScanResult>, HeraclitusError> {
            self.sondas.set(self.sondas.get() + 1);
            Ok(Some(PrunedScanResult {
                rows: vec![ep("Outro", "via-skip")],
                stats: None,
            }))
        }
        fn graph(&self) -> Result<TemporalGraph, HeraclitusError> {
            unimplemented!("graph: fora do ambito deste mock")
        }
        fn append(
            &self,
            _label: Option<&str>,
            _props: &[(String, Value)],
        ) -> Result<Lsn, HeraclitusError> {
            unimplemented!("append: fora do ambito deste mock")
        }
        fn recall(
            &self,
            _text: &str,
            _k: usize,
            _as_of: Option<Lsn>,
        ) -> Result<Vec<(Lsn, Episode, f32)>, HeraclitusError> {
            unimplemented!("recall: fora do ambito deste mock")
        }
        fn nearest(
            &self,
            _vector: &[f32],
            _k: usize,
            _as_of: Option<Lsn>,
        ) -> Result<Vec<(Lsn, Episode, f32)>, HeraclitusError> {
            unimplemented!("nearest: fora do ambito deste mock")
        }
        fn provenance(&self, _id: &str) -> Result<Vec<String>, HeraclitusError> {
            unimplemented!("provenance: fora do ambito deste mock")
        }
        fn neighbors(
            &self,
            _node: &str,
            _etype: Option<&str>,
            _as_of: Option<Lsn>,
            _min_confidence: f32,
        ) -> Result<Vec<NeighborRow>, HeraclitusError> {
            unimplemented!("neighbors: fora do ambito deste mock")
        }
        fn traverse(
            &self,
            _start: &str,
            _max_depth: usize,
            _as_of: Option<Lsn>,
            _min_confidence: f32,
        ) -> Result<Vec<(String, usize)>, HeraclitusError> {
            unimplemented!("traverse: fora do ambito deste mock")
        }
        fn match_edges(
            &self,
            _src: Option<&str>,
            _etype: Option<&str>,
            _dst: Option<&str>,
            _as_of: Option<Lsn>,
        ) -> Result<Vec<EdgeRow>, HeraclitusError> {
            unimplemented!("match_edges: fora do ambito deste mock")
        }
        fn community(
            &self,
            _node: &str,
            _as_of: Option<Lsn>,
        ) -> Result<Option<CommunityResult>, HeraclitusError> {
            unimplemented!("community: fora do ambito deste mock")
        }
        fn node_metrics(
            &self,
            _node: &str,
            _as_of: Option<Lsn>,
        ) -> Result<Option<MetricsResult>, HeraclitusError> {
            unimplemented!("node_metrics: fora do ambito deste mock")
        }
        fn edge_hypotheses(
            &self,
            _from: &str,
            _to: &str,
            _etype: &str,
            _as_of: Option<Lsn>,
        ) -> Result<Option<EdgeHypotheses>, HeraclitusError> {
            unimplemented!("edge_hypotheses: fora do ambito deste mock")
        }
        fn lsn_for_timestamp(&self, _ts_ms: u64) -> Result<Lsn, HeraclitusError> {
            unimplemented!("lsn_for_timestamp: fora do ambito deste mock")
        }
        fn resolve_entity(
            &self,
            _key: &str,
            _as_of: Option<Lsn>,
        ) -> Result<Option<String>, HeraclitusError> {
            unimplemented!("resolve_entity: fora do ambito deste mock")
        }
        fn entity_cluster(
            &self,
            _entity_id: &str,
            _as_of: Option<Lsn>,
        ) -> Result<Vec<String>, HeraclitusError> {
            unimplemented!("entity_cluster: fora do ambito deste mock")
        }
    }

    /// Auditoria 2026-09-05: o LIMIT tem de ser empurrado para a hidratação.
    /// Um posting com 1 000 LSNs e `LIMIT 5` custa 5 leituras — não 1 000.
    struct Contador {
        leituras: std::cell::Cell<usize>,
        /// LSNs materializados pelo lookup COMPLETO do posting (auditoria
        /// 2027-01-01 #3: um LIMIT pequeno não pode pagar o posting inteiro).
        materializados: std::cell::Cell<usize>,
        total: u64,
        index: bool,
    }

    impl QueryBackend for Contador {
        fn head(&self) -> Result<Lsn, HeraclitusError> {
            Ok(self.total)
        }
        fn scan(&self, _as_of: Option<Lsn>) -> Result<Vec<(Lsn, Episode)>, HeraclitusError> {
            unimplemented!("o planner tem de ir pelo indice, nao pelo varrimento")
        }
        fn scan_range(&self, from: Lsn, to: Lsn) -> Result<Vec<(Lsn, Episode)>, HeraclitusError> {
            (from..to.min(self.total))
                .map(|lsn| self.read_lsn(lsn).map(Option::unwrap))
                .collect()
        }
        fn attr_lookup(
            &self,
            _field: &str,
            _value: &str,
            _as_of: Option<Lsn>,
        ) -> Result<Option<Vec<(Lsn, Episode)>>, HeraclitusError> {
            unimplemented!("o planner pede LSNs, nao episodios hidratados")
        }
        fn attr_lookup_lsns(
            &self,
            field: &str,
            value: &str,
            _as_of: Option<Lsn>,
        ) -> Result<Option<Vec<Lsn>>, HeraclitusError> {
            let out = (self.index && field == "cor" && value == "azul")
                .then(|| (0..self.total).collect::<Vec<Lsn>>());
            if let Some(lsns) = &out {
                self.materializados
                    .set(self.materializados.get() + lsns.len());
            }
            Ok(out)
        }
        fn attr_lookup_lsns_pagina(
            &self,
            field: &str,
            value: &str,
            as_of: Option<Lsn>,
            depois_de: Option<Lsn>,
            limit: usize,
        ) -> Result<Option<Vec<Lsn>>, HeraclitusError> {
            if !(self.index && field == "cor" && value == "azul") {
                return Ok(None);
            }
            let bound = as_of.unwrap_or(self.total).min(self.total);
            let inicio = depois_de.map_or(0, |d| d + 1);
            Ok(Some((inicio..bound).take(limit).collect()))
        }
        fn read_lsn(&self, lsn: Lsn) -> Result<Option<(Lsn, Episode)>, HeraclitusError> {
            self.leituras.set(self.leituras.get() + 1);
            let mut e = Episode::new("a", EventKind::Observation, vec![]);
            e.attrs.insert("cor".into(), "azul".into());
            e.attrs.insert(
                "late".into(),
                if lsn >= QUERY_SCAN_CAP as u64 {
                    "yes"
                } else {
                    "no"
                }
                .into(),
            );
            Ok(Some((lsn, e)))
        }
        fn graph(&self) -> Result<TemporalGraph, HeraclitusError> {
            unimplemented!("graph: fora do ambito deste mock")
        }
        fn append(
            &self,
            _label: Option<&str>,
            _props: &[(String, Value)],
        ) -> Result<Lsn, HeraclitusError> {
            unimplemented!("append: fora do ambito deste mock")
        }
        fn recall(
            &self,
            _text: &str,
            _k: usize,
            _as_of: Option<Lsn>,
        ) -> Result<Vec<(Lsn, Episode, f32)>, HeraclitusError> {
            unimplemented!("recall: fora do ambito deste mock")
        }
        fn nearest(
            &self,
            _vector: &[f32],
            _k: usize,
            _as_of: Option<Lsn>,
        ) -> Result<Vec<(Lsn, Episode, f32)>, HeraclitusError> {
            unimplemented!("nearest: fora do ambito deste mock")
        }
        fn provenance(&self, _id: &str) -> Result<Vec<String>, HeraclitusError> {
            unimplemented!("provenance: fora do ambito deste mock")
        }
        fn neighbors(
            &self,
            _node: &str,
            _etype: Option<&str>,
            _as_of: Option<Lsn>,
            _min_confidence: f32,
        ) -> Result<Vec<NeighborRow>, HeraclitusError> {
            unimplemented!("neighbors: fora do ambito deste mock")
        }
        fn traverse(
            &self,
            _start: &str,
            _max_depth: usize,
            _as_of: Option<Lsn>,
            _min_confidence: f32,
        ) -> Result<Vec<(String, usize)>, HeraclitusError> {
            unimplemented!("traverse: fora do ambito deste mock")
        }
        fn match_edges(
            &self,
            _src: Option<&str>,
            _etype: Option<&str>,
            _dst: Option<&str>,
            _as_of: Option<Lsn>,
        ) -> Result<Vec<EdgeRow>, HeraclitusError> {
            unimplemented!("match_edges: fora do ambito deste mock")
        }
        fn community(
            &self,
            _node: &str,
            _as_of: Option<Lsn>,
        ) -> Result<Option<CommunityResult>, HeraclitusError> {
            unimplemented!("community: fora do ambito deste mock")
        }
        fn node_metrics(
            &self,
            _node: &str,
            _as_of: Option<Lsn>,
        ) -> Result<Option<MetricsResult>, HeraclitusError> {
            unimplemented!("node_metrics: fora do ambito deste mock")
        }
        fn edge_hypotheses(
            &self,
            _from: &str,
            _to: &str,
            _etype: &str,
            _as_of: Option<Lsn>,
        ) -> Result<Option<EdgeHypotheses>, HeraclitusError> {
            unimplemented!("edge_hypotheses: fora do ambito deste mock")
        }
        fn lsn_for_timestamp(&self, _ts_ms: u64) -> Result<Lsn, HeraclitusError> {
            unimplemented!("lsn_for_timestamp: fora do ambito deste mock")
        }
        fn resolve_entity(
            &self,
            _key: &str,
            _as_of: Option<Lsn>,
        ) -> Result<Option<String>, HeraclitusError> {
            unimplemented!("resolve_entity: fora do ambito deste mock")
        }
        fn entity_cluster(
            &self,
            _entity_id: &str,
            _as_of: Option<Lsn>,
        ) -> Result<Vec<String>, HeraclitusError> {
            unimplemented!("entity_cluster: fora do ambito deste mock")
        }
    }

    #[test]
    fn limit_e_empurrado_para_a_hidratacao_do_indice() {
        let be = Contador {
            leituras: std::cell::Cell::new(0),
            materializados: std::cell::Cell::new(0),
            total: 1000,
            index: true,
        };
        let lsns = |q: &str| -> Vec<u64> {
            crate::execute(q, &be)
                .unwrap()
                .as_array()
                .unwrap()
                .iter()
                .map(|r| r["lsn"].as_u64().unwrap())
                .collect()
        };
        // Sem ORDER BY: 5 linhas, 5 leituras.
        assert_eq!(
            lsns("MATCH (n) WHERE n.cor = \"azul\" RETURN n LIMIT 5"),
            vec![0, 1, 2, 3, 4]
        );
        assert_eq!(
            be.leituras.get(),
            5,
            "LIMIT 5 tem de custar 5 leituras, nao o posting inteiro"
        );
        // ORDER BY n.lsn DESC e a ordem natural invertida: 3 leituras, do fim.
        be.leituras.set(0);
        assert_eq!(
            lsns("MATCH (n) WHERE n.cor = \"azul\" RETURN n ORDER BY n.lsn DESC LIMIT 3"),
            vec![999, 998, 997]
        );
        assert_eq!(be.leituras.get(), 3);
        // `n.lsn` no WHERE corta a lista antes de se ler o log. (O pos-filtro
        // que rejeita linhas lidas esta em `audit_selective_limit_...`.)
        be.leituras.set(0);
        assert_eq!(
            lsns("MATCH (n) WHERE n.cor = \"azul\" AND n.lsn >= 10 RETURN n LIMIT 2"),
            vec![10, 11]
        );
        assert_eq!(be.leituras.get(), 2);
        // Outro ORDER BY precisa do conjunto inteiro: hidrata tudo, como sempre.
        be.leituras.set(0);
        let v = lsns("MATCH (n) WHERE n.cor = \"azul\" RETURN n ORDER BY n.agent_id ASC LIMIT 2");
        assert_eq!(v.len(), 2);
        assert_eq!(be.leituras.get(), 1000);
    }

    /// Auditoria 2027-01-01 #3: com tecto (LIMIT sem ORDER BY, ou ORDER BY
    /// lsn ASC) o planner tem de paginar o posting — nunca materializar os
    /// 100 000 LSNs para devolver 5 linhas.
    #[test]
    fn limit_pequeno_pagina_o_posting_sem_o_materializar() {
        let be = Contador {
            leituras: std::cell::Cell::new(0),
            materializados: std::cell::Cell::new(0),
            total: 100_000,
            index: true,
        };
        let lsns = |q: &str| -> Vec<u64> {
            crate::execute(q, &be)
                .unwrap()
                .as_array()
                .unwrap()
                .iter()
                .map(|r| r["lsn"].as_u64().unwrap())
                .collect()
        };
        assert_eq!(
            lsns("MATCH (n) WHERE n.cor = \"azul\" RETURN n LIMIT 5"),
            vec![0, 1, 2, 3, 4]
        );
        assert_eq!(be.leituras.get(), 5);
        assert_eq!(
            be.materializados.get(),
            0,
            "LIMIT 5 materializou o posting inteiro em vez de paginar"
        );
        // ORDER BY lsn ASC é a ordem natural: também pagina, e a janela
        // `n.lsn >=` entra como `depois_de`, sem varrer o prefixo.
        be.leituras.set(0);
        assert_eq!(
            lsns(
                "MATCH (n) WHERE n.cor = \"azul\" AND n.lsn >= 5000 RETURN n ORDER BY n.lsn ASC LIMIT 2"
            ),
            vec![5000, 5001]
        );
        assert_eq!(be.leituras.get(), 2);
        assert_eq!(be.materializados.get(), 0);
    }

    #[test]
    fn audit_selective_limit_after_old_candidate_cap() {
        for index in [false, true] {
            let be = Contador {
                leituras: std::cell::Cell::new(0),
                materializados: std::cell::Cell::new(0),
                total: QUERY_SCAN_CAP as u64 + 2,
                index,
            };
            let rows = crate::execute(
                "MATCH (n) WHERE n.cor = \"azul\" AND n.late = \"yes\" RETURN n LIMIT 2",
                &be,
            )
            .unwrap();
            let rows = rows.as_array().unwrap();
            assert_eq!(rows.len(), 2);
            assert_eq!(rows[0]["lsn"], QUERY_SCAN_CAP as u64);
            assert_eq!(rows[1]["lsn"], QUERY_SCAN_CAP as u64 + 1);
        }
    }

    #[test]
    fn audit_descending_scan_reads_the_global_tail() {
        let be = Contador {
            leituras: std::cell::Cell::new(0),
            materializados: std::cell::Cell::new(0),
            total: QUERY_SCAN_CAP as u64 + 2,
            index: false,
        };
        let rows = crate::execute("MATCH (n) RETURN n ORDER BY n.lsn DESC LIMIT 1", &be).unwrap();
        assert_eq!(rows[0]["lsn"], be.total - 1);
        assert!(be.leituras.get() <= 4096);
    }

    #[test]
    fn audit_fractional_and_negative_lsn_bounds_are_conservative() {
        let be = Contador {
            leituras: std::cell::Cell::new(0),
            materializados: std::cell::Cell::new(0),
            total: 3,
            index: false,
        };
        let rows = crate::execute("MATCH (n) WHERE n.lsn < 1.5 RETURN n", &be).unwrap();
        assert_eq!(rows.as_array().unwrap().len(), 2);
        let rows = crate::execute("MATCH (n) WHERE n.lsn > -1 RETURN n", &be).unwrap();
        assert_eq!(rows.as_array().unwrap().len(), 3);
    }

    fn conteudos(v: &serde_json::Value) -> Vec<String> {
        v.as_array()
            .unwrap()
            .iter()
            .map(|r| r["content"].as_str().unwrap_or("").to_string())
            .collect()
    }

    /// O defeito medido sobre 8 968 663 episodios reais: o rotulo so era
    /// pos-filtro sobre o varrimento capado, e `MATCH (n:Despesas)` devolvia 0
    /// linhas com os episodios a existirem. Com o rotulo encaminhado ao
    /// indice, o resultado vem "via-indice".
    #[test]
    fn o_rotulo_do_padrao_chega_ao_indice_kind() {
        let v = crate::execute("MATCH (n:Despesas) RETURN n", &Divergente::default()).unwrap();
        assert_eq!(
            conteudos(&v),
            vec!["via-indice"],
            "tinha de vir do indice, veio do varrimento"
        );
    }

    /// Sem regressao: o indice e exacto, o pos-filtro nao. Um rotulo com outra
    /// capitalizacao da `Some(vazio)` no indice e tem de RECUAR para o
    /// varrimento (onde o pos-filtro insensivel o encontra) — nunca tomar o
    /// vazio como resposta final.
    #[test]
    fn rotulo_com_capitalizacao_diferente_recua_para_o_varrimento() {
        let v = crate::execute("MATCH (n:despesas) RETURN n", &Divergente::default()).unwrap();
        assert_eq!(conteudos(&v), vec!["via-scan"]);
    }

    /// Um kind que nao existe: indice vazio, varrimento sem ele -> 0 linhas,
    /// sem panico.
    #[test]
    fn kind_inexistente_da_zero_linhas() {
        let v = crate::execute("MATCH (n:Fantasma) RETURN n", &Divergente::default()).unwrap();
        assert!(conteudos(&v).is_empty());
    }

    /// Auditoria 2026-09-05: o EXPLAIN consultava UM so hint (o do skip-scan)
    /// enquanto o executor decide por uma cascata de quatro caminhos. Para
    /// `WHERE n.kind = "X" AND n.agent_id = "a"` imprimia contadores de I/O de
    /// um plano que a query nunca faz — e PAGAVA a sonda (ate 250 000 leituras),
    /// que alem disso escreve no slot `last_pruned_scan` e na EMA que decide
    /// caminhos de acesso FUTUROS.
    #[test]
    fn explain_anuncia_o_caminho_que_a_execucao_toma() {
        let explicar = |q: &str, be: &Divergente| -> String {
            crate::execute(&format!("EXPLAIN {q}"), be)
                .unwrap()
                .as_str()
                .unwrap()
                .to_string()
        };

        // (a) Indice de atributos vence o skip-scan — como no executor.
        let be = Divergente::default();
        let q = "MATCH (n) WHERE n.kind = \"Despesas\" AND n.agent_id = \"a\" RETURN n";
        let saida = explicar(q, &be);
        assert!(saida.contains("_kind"), "{saida}");
        assert!(!saida.contains("StoragePruning"), "{saida}");
        assert_eq!(
            be.sondas.get(),
            0,
            "o EXPLAIN sondou um caminho que a execucao nao usa"
        );
        // EQUIVALENCIA: as LINHAS nao mudam e o conteudo denuncia o caminho —
        // a execucao vai mesmo pelo indice, que e o que o EXPLAIN anuncia.
        assert_eq!(
            conteudos(&crate::execute(q, &be).unwrap()),
            vec!["via-indice"]
        );
        assert_eq!(be.sondas.get(), 0, "a execucao tambem nao sonda o zone map");

        // (b) Quando o skip-scan E o vencedor, o EXPLAIN continua a explica-lo
        // (e a sonda-lo uma vez), como sempre fez.
        let be = Divergente::default();
        let q = "MATCH (n) WHERE n.agent_id = \"a\" RETURN n";
        let saida = explicar(q, &be);
        assert!(saida.contains("StoragePruning"), "{saida}");
        assert_eq!(be.sondas.get(), 1);
        assert_eq!(
            conteudos(&crate::execute(q, &be).unwrap()),
            vec!["via-skip"]
        );

        // (c) Rotulo do padrao, sem WHERE: o caminho e o indice `_kind`.
        let be = Divergente::default();
        let saida = explicar("MATCH (n:Despesas) RETURN n", &be);
        assert!(saida.contains("_kind"), "{saida}");
        assert_eq!(be.sondas.get(), 0);

        // (d) Sem hint nenhum: varrimento por janela, anunciado como tal.
        let be = Divergente::default();
        let saida = explicar("MATCH (n) RETURN n", &be);
        assert!(saida.contains("WindowScan"), "{saida}");
        assert_eq!(be.sondas.get(), 0);
    }
}

#[cfg(test)]
mod testes_valid_at_precisao {
    //! Auditoria 2026-09-05: o VALID AT chega ao comparador como `u64` exacto,
    //! mas `valid_at_matches` degradava as fronteiras para `f64` — a mantissa
    //! de 53 bits colapsa todos os valores de um mesmo quantum e a comparacao
    //! inverte-se acima de 2^53 (tempo do mundo em nanossegundos: ~1,8e18).
    use super::*;
    use heraclitus_core::{Episode, EventKind};

    const DOIS_53: u64 = 9_007_199_254_740_992; // 2^53
    const DOIS_53_MAIS_1: u64 = 9_007_199_254_740_993; // nao representavel em f64

    fn facto() -> Episode {
        Episode::new("ag", EventKind::Observation, b"facto".to_vec())
    }

    /// `2^53+1 as f64` arredonda para `2^53`, logo `from <= t` dava true onde a
    /// semantica exacta diz false: o facto AINDA NAO comecou.
    #[test]
    fn fronteira_inferior_acima_de_2_53_e_exacta() {
        let mut e = facto();
        e.valid_from = Some(DOIS_53_MAIS_1);
        assert!(
            !valid_at_matches(&e, DOIS_53),
            "o facto so passa a valer em 2^53+1"
        );
        assert!(valid_at_matches(&e, DOIS_53_MAIS_1));
    }

    /// O erro corta nos DOIS sentidos: aqui o f64 excluia um facto ainda valido.
    #[test]
    fn fronteira_superior_acima_de_2_53_e_exacta() {
        let mut e = facto();
        e.valid_to = Some(DOIS_53_MAIS_1);
        assert!(
            valid_at_matches(&e, DOIS_53),
            "2^53 ainda esta dentro de [from, to)"
        );
        assert!(
            !valid_at_matches(&e, DOIS_53_MAIS_1),
            "[from, to) e meio-aberto"
        );
    }

    /// O fallback de compatibilidade (attrs, convencao pre-v4) e inteiro na
    /// esmagadora maioria dos casos — tem de ser lido em u64, como ja acontece
    /// do lado do grafo (`temporal.rs`).
    #[test]
    fn fallback_por_attrs_inteiro_e_exacto() {
        let mut e = facto();
        e.attrs
            .insert("valid_from".into(), DOIS_53_MAIS_1.to_string());
        assert!(!valid_at_matches(&e, DOIS_53));
        assert!(valid_at_matches(&e, DOIS_53_MAIS_1));
    }

    /// Sem regressao: um attr NAO inteiro continua a ser aceite pelo f64 — se
    /// deixasse de o ser, o facto passava silenciosamente a atemporal.
    #[test]
    fn fallback_por_attrs_nao_inteiro_continua_a_valer() {
        let mut e = facto();
        e.attrs.insert("valid_from".into(), "1000.5".into());
        assert!(!valid_at_matches(&e, 1000), "1000.5 <= 1000 e falso");
        assert!(valid_at_matches(&e, 1001));
    }
}

#[cfg(test)]
mod testes_topk_vetores_residentes {
    //! Soak nightly de 20/10/2026: `ORDER BY DIST_*(...) ASC LIMIT k` passa a
    //! sair dos vetores residentes do backend. O contrato é dar EXACTAMENTE o
    //! que o varrimento daria. Cada teste corre a mesma consulta duas vezes,
    //! com e sem vetores residentes, e compara as linhas.
    use super::*;
    use crate::backend::*;
    use heraclitus_core::{Episode, EventKind, ProductPoint};
    use heraclitus_index_graph::temporal::TemporalGraph;
    use std::cell::Cell;

    fn ponto(hyp: Vec<f32>) -> ProductPoint {
        ProductPoint {
            hyp,
            sph: vec![],
            euc: vec![],
        }
    }

    /// O log em memória e, ao lado, o que um índice vetorial — e, se pedido,
    /// um índice de `agent_id` — diriam dele. Partilhado com
    /// `testes_indice_de_builtin`.
    pub(super) struct Vetores {
        linhas: Vec<Episode>,
        residentes: Option<Vec<(Lsn, ProductPoint)>>,
        por_agente: bool,
        pub(super) lidas: Cell<usize>,
        pub(super) varridas: Cell<u64>,
    }

    impl Vetores {
        pub(super) fn novo(
            linhas: Vec<Episode>,
            residentes: Option<Vec<(Lsn, ProductPoint)>>,
        ) -> Self {
            Self {
                linhas,
                residentes,
                por_agente: false,
                lidas: Cell::new(0),
                varridas: Cell::new(0),
            }
        }

        /// Um índice de `agent_id` como o do `Engine`: guarda o valor aparado,
        /// devolve um superconjunto e recusa valores com espaço nas pontas.
        pub(super) fn com_indice_de_agente(mut self) -> Self {
            self.por_agente = true;
            self
        }

        /// Um índice fiel: um vetor por episódio com embedding.
        fn fiel(linhas: &[Episode]) -> Vec<(Lsn, ProductPoint)> {
            linhas
                .iter()
                .enumerate()
                .filter_map(|(l, e)| e.embedding.clone().map(|p| (l as Lsn, p)))
                .collect()
        }
    }

    impl QueryBackend for Vetores {
        fn head(&self) -> Result<Lsn, HeraclitusError> {
            Ok(self.linhas.len() as Lsn)
        }
        fn scan(&self, as_of: Option<Lsn>) -> Result<Vec<(Lsn, Episode)>, HeraclitusError> {
            self.scan_range(0, as_of.unwrap_or(Lsn::MAX))
        }
        fn scan_range(&self, from: Lsn, to: Lsn) -> Result<Vec<(Lsn, Episode)>, HeraclitusError> {
            let to = to.min(self.linhas.len() as Lsn);
            self.varridas
                .set(self.varridas.get() + to.saturating_sub(from));
            Ok((from..to)
                .map(|l| (l, self.linhas[l as usize].clone()))
                .collect())
        }
        fn read_lsn(&self, lsn: Lsn) -> Result<Option<(Lsn, Episode)>, HeraclitusError> {
            self.lidas.set(self.lidas.get() + 1);
            Ok(self.linhas.get(lsn as usize).cloned().map(|e| (lsn, e)))
        }
        fn resident_vectors(
            &self,
            from: Lsn,
            to: Lsn,
            visitar: &mut dyn FnMut(Lsn, &ProductPoint, f64),
        ) -> Result<bool, HeraclitusError> {
            let Some(r) = &self.residentes else {
                return Ok(false);
            };
            for (l, p) in r.iter().filter(|(l, _)| (from..to).contains(l)) {
                visitar(*l, p, norma(p));
            }
            Ok(true)
        }
        fn builtin_eq_lsns(
            &self,
            field: &str,
            value: &str,
            as_of: Option<Lsn>,
        ) -> Result<Option<Vec<Lsn>>, HeraclitusError> {
            if !self.por_agente || field != "agent_id" || value.is_empty() || value != value.trim()
            {
                return Ok(None);
            }
            let teto = as_of.unwrap_or(Lsn::MAX);
            Ok(Some(
                self.linhas
                    .iter()
                    .enumerate()
                    .map(|(l, e)| (l as Lsn, e))
                    .filter(|(l, e)| *l < teto && e.agent_id.trim() == value)
                    .map(|(l, _)| l)
                    .collect(),
            ))
        }
        fn attr_lookup(
            &self,
            _field: &str,
            _value: &str,
            _as_of: Option<Lsn>,
        ) -> Result<Option<Vec<(Lsn, Episode)>>, HeraclitusError> {
            Ok(None)
        }
        fn graph(&self) -> Result<TemporalGraph, HeraclitusError> {
            unimplemented!("graph: fora do ambito deste mock")
        }
        fn append(
            &self,
            _label: Option<&str>,
            _props: &[(String, Value)],
        ) -> Result<Lsn, HeraclitusError> {
            unimplemented!("append: fora do ambito deste mock")
        }
        fn recall(
            &self,
            _text: &str,
            _k: usize,
            _as_of: Option<Lsn>,
        ) -> Result<Vec<(Lsn, Episode, f32)>, HeraclitusError> {
            unimplemented!("recall: fora do ambito deste mock")
        }
        fn nearest(
            &self,
            _vector: &[f32],
            _k: usize,
            _as_of: Option<Lsn>,
        ) -> Result<Vec<(Lsn, Episode, f32)>, HeraclitusError> {
            unimplemented!("nearest: fora do ambito deste mock")
        }
        fn provenance(&self, _id: &str) -> Result<Vec<String>, HeraclitusError> {
            unimplemented!("provenance: fora do ambito deste mock")
        }
        fn neighbors(
            &self,
            _node: &str,
            _etype: Option<&str>,
            _as_of: Option<Lsn>,
            _min_confidence: f32,
        ) -> Result<Vec<NeighborRow>, HeraclitusError> {
            unimplemented!("neighbors: fora do ambito deste mock")
        }
        fn traverse(
            &self,
            _start: &str,
            _max_depth: usize,
            _as_of: Option<Lsn>,
            _min_confidence: f32,
        ) -> Result<Vec<(String, usize)>, HeraclitusError> {
            unimplemented!("traverse: fora do ambito deste mock")
        }
        fn match_edges(
            &self,
            _src: Option<&str>,
            _etype: Option<&str>,
            _dst: Option<&str>,
            _as_of: Option<Lsn>,
        ) -> Result<Vec<EdgeRow>, HeraclitusError> {
            unimplemented!("match_edges: fora do ambito deste mock")
        }
        fn community(
            &self,
            _node: &str,
            _as_of: Option<Lsn>,
        ) -> Result<Option<CommunityResult>, HeraclitusError> {
            unimplemented!("community: fora do ambito deste mock")
        }
        fn node_metrics(
            &self,
            _node: &str,
            _as_of: Option<Lsn>,
        ) -> Result<Option<MetricsResult>, HeraclitusError> {
            unimplemented!("node_metrics: fora do ambito deste mock")
        }
        fn edge_hypotheses(
            &self,
            _from: &str,
            _to: &str,
            _etype: &str,
            _as_of: Option<Lsn>,
        ) -> Result<Option<EdgeHypotheses>, HeraclitusError> {
            unimplemented!("edge_hypotheses: fora do ambito deste mock")
        }
        fn lsn_for_timestamp(&self, _ts_ms: u64) -> Result<Lsn, HeraclitusError> {
            unimplemented!("lsn_for_timestamp: fora do ambito deste mock")
        }
        fn resolve_entity(
            &self,
            _key: &str,
            _as_of: Option<Lsn>,
        ) -> Result<Option<String>, HeraclitusError> {
            unimplemented!("resolve_entity: fora do ambito deste mock")
        }
        fn entity_cluster(
            &self,
            _entity_id: &str,
            _as_of: Option<Lsn>,
        ) -> Result<Vec<String>, HeraclitusError> {
            unimplemented!("entity_cluster: fora do ambito deste mock")
        }
    }

    fn norma(p: &ProductPoint) -> f64 {
        heraclitus_manifold::PreparedPoint::new(&Default::default(), p).hyp_norm()
    }

    /// xorshift64: determinístico, sem depender de `rand` nos testes.
    struct Sorte(u64);

    impl Sorte {
        fn proximo(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
        fn ate(&mut self, n: u64) -> u64 {
            self.proximo() % n
        }
    }

    fn episodio(i: usize, embedding: Option<ProductPoint>) -> Episode {
        let mut e = Episode::new("a", EventKind::Observation, format!("e{i}").into_bytes());
        e.embedding = embedding;
        e
    }

    /// Coordenadas de uma grelha pequena, para haver muitos empates de
    /// distância; alguns sem embedding e alguns com a dimensão errada.
    fn log_aleatorio(sorte: &mut Sorte, n: usize) -> Vec<Episode> {
        (0..n)
            .map(|i| {
                let coord = |s: &mut Sorte| s.ate(4) as f32 / 10.0;
                let embedding = match sorte.ate(20) {
                    0..=2 => None,
                    3 => Some(ponto(vec![coord(sorte), coord(sorte), coord(sorte)])),
                    _ => Some(ponto(vec![coord(sorte), coord(sorte)])),
                };
                let mut e = episodio(i, embedding);
                let cor = if sorte.ate(2) == 0 { "azul" } else { "verde" };
                e.attrs.insert("cor".into(), cor.into());
                e
            })
            .collect()
    }

    fn igual_ao_varrimento(
        gql: &str,
        linhas: &[Episode],
        residentes: Vec<(Lsn, ProductPoint)>,
    ) -> Vetores {
        let referencia = Vetores::novo(linhas.to_vec(), None);
        let esperado = crate::execute(gql, &referencia).unwrap();
        let be = Vetores::novo(linhas.to_vec(), Some(residentes));
        let obtido = crate::execute(gql, &be).unwrap();
        assert_eq!(obtido, esperado, "{gql}");
        be
    }

    const CONSULTAS: &[&str] = &[
        "MATCH (n) RETURN n ORDER BY DIST_HYP([0.1, 0.2]) ASC LIMIT 0",
        "MATCH (n) RETURN n ORDER BY DIST_HYP([0.1, 0.2]) ASC LIMIT 1",
        "MATCH (n) RETURN n ORDER BY DIST_HYP([0.1, 0.2]) ASC LIMIT 7",
        "MATCH (n) RETURN n ORDER BY DIST_HYP([0.0, 0.0]) LIMIT 1000",
        "MATCH (n) RETURN n ORDER BY DIST_PRODUCT([0.3, 0.1]) ASC LIMIT 5",
        "MATCH (n) RETURN n ORDER BY DIST_HYP([0.1, 0.2, 0.3]) ASC LIMIT 5",
        "MATCH (n) RETURN n ORDER BY DIST_HYP([0.2, 0.2]) DESC LIMIT 5",
        "MATCH (n) WHERE n.cor = \"azul\" RETURN n ORDER BY DIST_HYP([0.1, 0.1]) ASC LIMIT 5",
        "MATCH (n) WHERE n.lsn >= 7 AND n.lsn < 90 RETURN n ORDER BY DIST_HYP([0.2, 0.1]) ASC LIMIT 6",
        "MATCH (n) AS OF LSN 50 RETURN n ORDER BY DIST_HYP([0.1, 0.0]) ASC LIMIT 4",
    ];

    #[test]
    fn indice_fiel_da_o_mesmo_que_o_varrimento() {
        for semente in 1..=40u64 {
            let mut sorte = Sorte(semente.wrapping_mul(0x9E37_79B9_7F4A_7C15));
            let n = 1 + sorte.ate(150) as usize;
            let linhas = log_aleatorio(&mut sorte, n);
            for gql in CONSULTAS {
                igual_ao_varrimento(gql, &linhas, Vetores::fiel(&linhas));
            }
        }
    }

    /// Eventos que nunca chegam ao índice (AgentEvidence, frames H-VM, EventId
    /// repetido, escrita em voo) faltam na lista e o planner lê-os do log,
    /// mesmo quando um deles é o mais próximo de todos.
    #[test]
    fn lacunas_do_indice_sao_lidas_do_log() {
        for semente in 1..=40u64 {
            let mut sorte = Sorte(semente.wrapping_mul(0xD1B5_4A32_D192_ED03));
            let n = 1 + sorte.ate(150) as usize;
            let linhas = log_aleatorio(&mut sorte, n);
            let residentes: Vec<_> = Vetores::fiel(&linhas)
                .into_iter()
                .filter(|_| sorte.ate(10) >= 3)
                .collect();
            for gql in CONSULTAS {
                igual_ao_varrimento(gql, &linhas, residentes.clone());
            }
        }

        let mut linhas: Vec<Episode> = (0..20)
            .map(|i| episodio(i, Some(ponto(vec![0.3, 0.3]))))
            .collect();
        linhas[13].embedding = Some(ponto(vec![0.1, 0.1]));
        let residentes = Vetores::fiel(&linhas)
            .into_iter()
            .filter(|(l, _)| *l != 13)
            .collect();
        let gql = "MATCH (n) RETURN n ORDER BY DIST_HYP([0.1, 0.1]) ASC LIMIT 1";
        let be = igual_ao_varrimento(gql, &linhas, residentes);
        assert_eq!(be.varridas.get(), 1, "só a lacuna é varrida");
        assert_eq!(be.lidas.get(), 1, "só a linha devolvida é hidratada");
    }

    /// Sem lacunas o atalho não varre nada e hidrata só o LIMIT.
    #[test]
    fn indice_completo_hidrata_so_o_limit() {
        let linhas: Vec<Episode> = (0..5_000)
            .map(|i| episodio(i, Some(ponto(vec![(i % 97) as f32 / 1000.0, 0.01]))))
            .collect();
        let gql = "MATCH (n) RETURN n ORDER BY DIST_HYP([0.05, 0.01]) ASC LIMIT 10";
        let be = igual_ao_varrimento(gql, &linhas, Vetores::fiel(&linhas));
        assert_eq!(be.varridas.get(), 0);
        assert_eq!(be.lidas.get(), 10);
    }

    /// Com mais vetores do que os que se guardam, os que as normas afastam não
    /// se medem, e a resposta é a mesma: com pontos fora da bola, à distância
    /// zero, com `NaN`, repetidos e em qualquer dimensão.
    #[test]
    fn o_corte_pelas_normas_nao_muda_a_resposta() {
        for (semente, dim) in [(1u64, 1usize), (2, 2), (3, 2), (4, 5)] {
            let mut sorte = Sorte(semente.wrapping_mul(0x9E37_79B9_7F4A_7C15));
            let linhas: Vec<Episode> = (0..20_000)
                .map(|i| {
                    let mut v: Vec<f32> = (0..dim)
                        .map(|_| (sorte.ate(2001) as f32 - 1000.0) / 1100.0)
                        .collect();
                    match sorte.ate(500) {
                        0 => v[0] = f32::NAN,
                        1 => v[0] = 3.0,
                        2 => v.fill(0.1),
                        3 => v.fill(0.1 + f32::EPSILON),
                        _ => {}
                    }
                    let mut e = episodio(i, (sorte.ate(900) != 0).then(|| ponto(v)));
                    let cor = if i % 60 == 0 { "azul" } else { "verde" };
                    e.attrs.insert("cor".into(), cor.into());
                    e
                })
                .collect();
            let mut gastou = false;
            for x in ["0.1", "0.0", "0.99", "7.0"] {
                let q = vec![x; dim].join(", ");
                for resto in ["LIMIT 10", "LIMIT 900"] {
                    let gql = format!("MATCH (n) RETURN n ORDER BY DIST_HYP([{q}]) ASC {resto}");
                    let be = igual_ao_varrimento(&gql, &linhas, Vetores::fiel(&linhas));
                    assert!(be.varridas.get() < 100, "{gql}: {}", be.varridas.get());
                }
                // Um filtro que gasta as primeiras 256 e chega nas 4096.
                let gql = format!(
                    "MATCH (n) WHERE n.cor = \"azul\" RETURN n ORDER BY DIST_HYP([{q}]) ASC LIMIT 10"
                );
                let be = igual_ao_varrimento(&gql, &linhas, Vetores::fiel(&linhas));
                assert!(be.varridas.get() < 100, "{gql}: {}", be.varridas.get());
                gastou |= be.lidas.get() > 500;
            }
            assert!(gastou, "nenhuma consulta precisou de mais do que 256");
        }
    }

    /// Acima do tecto do varrimento não há o que materializar.
    #[test]
    fn mais_vetores_do_que_o_tecto_do_varrimento() {
        let n = QUERY_SCAN_CAP + 10;
        let mut linhas = vec![episodio(0, Some(ponto(vec![0.5, 0.5]))); n];
        linhas[n - 1].embedding = Some(ponto(vec![0.1, 0.1]));
        let be = Vetores::novo(linhas.clone(), Some(Vetores::fiel(&linhas)));
        let gql = "MATCH (n) RETURN n ORDER BY DIST_HYP([0.1, 0.1]) ASC LIMIT 2";
        let r = crate::execute(gql, &be).unwrap();
        assert_eq!((&r[0]["lsn"], &r[1]["lsn"]), (&json!(n - 1), &json!(0)));
        assert_eq!(be.lidas.get(), 2);
    }

    /// Um ponto residente que já não descreve o episódio (crypto-shred apagou
    /// o embedding, índice desactualizado) é detectado quando chega a ser
    /// hidratado, e o planner varre como antes. Dois vetores no mesmo LSN
    /// também mandam varrer.
    #[test]
    fn indice_desactualizado_ou_repetido_recua_para_o_varrimento() {
        let mut linhas: Vec<Episode> = (0..30)
            .map(|i| episodio(i, Some(ponto(vec![0.2, (i % 5) as f32 / 10.0]))))
            .collect();
        let gql = "MATCH (n) RETURN n ORDER BY DIST_HYP([0.0, 0.0]) ASC LIMIT 3";

        // O índice ainda tem o ponto mais próximo de todos para um episódio
        // cujo embedding deixou de se ler.
        let mut residentes = Vetores::fiel(&linhas);
        linhas[4].embedding = None;
        residentes[4].1 = ponto(vec![0.0, 0.0]);
        let be = igual_ao_varrimento(gql, &linhas, residentes);
        assert_eq!(be.varridas.get(), 30, "recuou para o varrimento completo");

        // LSN repetido.
        let mut residentes = Vetores::fiel(&linhas);
        residentes.push((9, ponto(vec![0.0, 0.0])));
        let be = igual_ao_varrimento(gql, &linhas, residentes);
        assert_eq!(be.varridas.get(), 30);
    }

    /// DESC não usa o atalho: o `+inf` de quem não tem embedding vem primeiro.
    #[test]
    fn desc_continua_a_varrer() {
        let linhas: Vec<Episode> = (0..10)
            .map(|i| episodio(i, (i != 6).then(|| ponto(vec![0.1, i as f32 / 100.0]))))
            .collect();
        let gql = "MATCH (n) RETURN n ORDER BY DIST_HYP([0.1, 0.0]) DESC LIMIT 2";
        let be = igual_ao_varrimento(gql, &linhas, Vetores::fiel(&linhas));
        assert_eq!(be.varridas.get(), 10);
    }
}

#[cfg(test)]
mod testes_indice_de_builtin {
    //! Soak nightly de 20/10/2026: `WHERE n.agent_id = "x"` passa a sair de um
    //! índice completo do builtin (`builtin_eq_lsns`) em vez do skip-scan, que
    //! não salta nada quando o agente aparece em todos os segmentos. Contrato:
    //! as MESMAS linhas, pela mesma ordem, que o varrimento.
    use super::testes_topk_vetores_residentes::Vetores;
    use heraclitus_core::{Episode, EventKind};

    /// Agentes repetidos, um com espaço nas pontas (que o índice guarda
    /// aparado e o pós-filtro tem de recusar) e um atributo para filtrar.
    fn log(n: usize) -> Vec<Episode> {
        let agentes = ["ana", " ana ", "bia", "eva", "ana"];
        (0..n)
            .map(|i| {
                let mut e = Episode::new(
                    agentes[i % agentes.len()],
                    EventKind::Observation,
                    format!("e{i}").into_bytes(),
                );
                let cor = if i % 3 == 0 { "azul" } else { "verde" };
                e.attrs.insert("cor".into(), cor.into());
                e
            })
            .collect()
    }

    fn igual_ao_varrimento(gql: &str, linhas: &[Episode]) -> Vetores {
        let referencia = Vetores::novo(linhas.to_vec(), None);
        let esperado = crate::execute(gql, &referencia).unwrap();
        let be = Vetores::novo(linhas.to_vec(), None).com_indice_de_agente();
        let obtido = crate::execute(gql, &be).unwrap();
        assert_eq!(obtido, esperado, "{gql}");
        be
    }

    #[test]
    fn indice_de_agente_da_o_mesmo_que_o_varrimento() {
        let linhas = log(97);
        for gql in [
            "MATCH (n) WHERE n.agent_id = \"ana\" RETURN n LIMIT 0",
            "MATCH (n) WHERE n.agent_id = \"ana\" RETURN n LIMIT 3",
            "MATCH (n) WHERE n.agent_id = \"ana\" RETURN n",
            "MATCH (n) WHERE n.agent_id = \" ana \" RETURN n",
            "MATCH (n) WHERE n.agent_id = \"ninguem\" RETURN n LIMIT 5",
            "MATCH (n) WHERE n.agent_id = \"bia\" RETURN n ORDER BY n.lsn DESC LIMIT 4",
            "MATCH (n) WHERE n.agent_id = \"ana\" RETURN n ORDER BY n.content ASC LIMIT 4",
            "MATCH (n) WHERE n.agent_id = \"eva\" AS OF LSN 40 RETURN n",
            "MATCH (n) WHERE n.agent_id = \"ana\" AND n.lsn >= 20 RETURN n LIMIT 6",
            "MATCH (n) WHERE n.agent_id = \"ana\" OR n.agent_id = \"bia\" RETURN n LIMIT 6",
        ] {
            igual_ao_varrimento(gql, &linhas);
        }
    }

    /// Com o índice, um `LIMIT k` custa `k` leituras e nenhum varrimento.
    #[test]
    fn limit_custa_k_leituras_sem_varrimento() {
        let linhas = log(5_000);
        let be = igual_ao_varrimento(
            "MATCH (n) WHERE n.agent_id = \"bia\" RETURN n LIMIT 10",
            &linhas,
        );
        assert_eq!(be.varridas.get(), 0);
        assert_eq!(be.lidas.get(), 10);
    }

    /// O EXPLAIN mostra o caminho que a execução toma.
    #[test]
    fn explain_mostra_o_indice_do_builtin() {
        let be = Vetores::novo(log(10), None).com_indice_de_agente();
        let plano = crate::execute(
            "EXPLAIN MATCH (n) WHERE n.agent_id = \"ana\" RETURN n LIMIT 3",
            &be,
        )
        .unwrap();
        let texto = plano.as_str().unwrap();
        assert!(texto.contains("BuiltinIndex"), "{texto}");
        assert_eq!(be.varridas.get(), 0, "o EXPLAIN não varre");
    }
}
