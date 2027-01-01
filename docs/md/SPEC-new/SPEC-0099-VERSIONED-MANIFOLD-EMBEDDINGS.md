# SPEC-0099 — Versioned Product Manifold & Embedding Migration

**Design status:** Approved for publication · **Implementation status:** NOT IMPLEMENTED (no code or test claim).

> Esta SPEC define contratos e requisitos. O HeraclitusDB permanece uma base de memória e auditoria: agentes externos fazem raciocínio, geração, escolha de ações e uso de ferramentas. O banco persiste registros, proveniência, versões e resultados; não é um agente autônomo.

**Priority:** P2 · **Targets:** core, manifold, index-vector, distill. **Depends:** SPEC-0050, SPEC-HVM-001.

## Problema
ProductPoint contém coordenadas hiperbólicas, esféricas e euclidianas. Embeddings de encoders, dimensões ou curvaturas diferentes não podem ser misturados no mesmo índice sem identidade explícita de espaço.

## ManifoldDescriptor
Versão, manifold_id, fingerprint de modelo/encoder, dimensões, curvaturas, normalização, quantização e registered_at_lsn. Preferir extensão versionada do catálogo/manifesto; attrs não validados não podem ser a única fonte. Dados legados precisam mapeamento explícito; geração desconhecida não é assumida como atual.

## Migração e recall
Particionar HNSW por geração ou usar ManifoldBridge validada. Treino com anchors determinísticos e relatório de erro residual. Procrustes ortogonal pode servir para Euclidiana/Esférica; hiperbólica exige mapas em espaço tangente e invariantes da bola de Poincaré. Dimensões iguais não provam compatibilidade. Re-embedding é tarefa de serviço externo/background, resumível, rate-limited e dual-read. Preservar vetores de origem até validação. Nenhuma migração altera bytes históricos HRKL v6.

## Determinismo
Para scores que afetam decisões duráveis, definir política numérica e desempate. Usar quantização H-VM somente se API/semântica reais forem adequadas; não alegar equivalência GPU/CPU automática. O banco valida identidade/compatibilidade de espaço e armazena resultados; não escolhe nem treina encoders.

## Aceitação
Mismatch rejeitado; fingerprint divergente tratado; invariantes Poincaré/esfera; residual bridge; recall entre gerações; migração restart/idempotência; ranking determinístico; legado compatível; nenhum layout HRKL v6 alterado.
