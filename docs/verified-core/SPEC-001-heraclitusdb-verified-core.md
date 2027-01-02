# HeraclitusDB Verified Core — Especificação de Arquitetura e Verificação

**Documento:** HERACLITUS-VCORE-SPEC-001  
**Estado:** Proposta normativa para implementação experimental  
**Versão:** 1.0.0

> Esta especificação define um núcleo a construir. A publicação não significa que o HeraclitusDB atual já possui provas formais completas. Rattle/AnTT é uma trilha experimental, não uma dependência de produção.

## 1. Objetivo e fronteira

Definir um núcleo mínimo e independente para histórico append-only, integridade criptográfica e provas verificáveis fora do processo e da máquina que operam o banco.

Um terceiro deve conseguir verificar, sem acessar o servidor ou a base original: integridade dos bytes canônicos, inclusão de eventos, consistência entre checkpoints e autenticidade criptográfica de checkpoints sob uma chave pública e política de confiança fornecidas explicitamente.

API HTTP, CLI, painel, SDKs, parser Cypher/GQL, índices, analytics, Raft, HSM operacional, testemunhas externas, cloud, workflows LGPD e interpretação jurídica permanecem fora do core.

## 2. Princípios

1. Verificação offline e independente do servidor.
2. Codificação canônica e versionada.
3. Separação entre integridade, autenticidade, autoria e veracidade.
4. Histórico monotônico e append-only.
5. Fail closed para provas incompletas ou inválidas.
6. Domínio de confiança, chaves e algoritmos explícitos.
7. Provas com escopo; inclusão não equivale a completude nem autoria.
8. Independência total do JEPADB: nenhum log, catálogo ou estado compartilhado.

## 3. Módulos propostos

| Módulo | Responsabilidade |
|---|---|
| `hvc-types` | tipos, IDs, versões e erros |
| `hvc-canonical` | codificação canônica de eventos e checkpoints |
| `hvc-hash` | hashes, domain separation e composição de nós |
| `hvc-log-model` | estado abstrato e transições append-only |
| `hvc-tree` | construção e validação de provas de inclusão |
| `hvc-checkpoint` | estado assinado e continuidade entre checkpoints |
| `hvc-signature` | verificação de assinaturas e identificação de algoritmo |
| `hvc-verify` | verificador offline independente |
| `hvc-storage-adapter` | contrato mínimo de I/O, sem política de servidor |
| `hvc-proof-tests` | vetores, propriedades e casos adversariais |

O verificador não depende de servidor, rede, storage ou banco original. A biblioteca criptográfica e suas hipóteses devem ser explicitamente identificadas.

## 4. Modelo abstrato

O histórico é uma sequência finita de eventos canônicos:

`L_n = [e_0, e_1, ..., e_(n-1)]`

Cada evento tem posição, identificador, payload canônico e compromisso criptográfico. Um checkpoint representa um prefixo declarado do histórico.

A especificação deve definir byte a byte: serialização, domínio dos hashes, construção da raiz, checkpoint, mensagem assinada, prova de inclusão, prova de consistência e comportamento para versões/algoritmos desconhecidos.

Não se pode assumir que qualquer árvore Merkle prova automaticamente consistência append-only. O algoritmo e o formato das provas precisam ser especificados com vetores de teste.

## 5. Append e checkpoint

### Append

1. Validar campos e limites.
2. Canonicalizar o evento.
3. Calcular compromisso criptográfico com domain separation.
4. Persistir evento e metadados.
5. Atualizar estado lógico append-only.
6. Criar checkpoint somente após o estado correspondente estar confirmado segundo a política de durabilidade.
7. Assinar bytes canônicos do checkpoint com chave identificada.

Uma assinatura não prova persistência do payload, a menos que o protocolo estabeleça essa relação.

### Checkpoint

Campos mínimos:
- identificador do banco/domínio;
- versão do protocolo;
- algoritmo de hash;
- tamanho do prefixo/histórico;
- raiz criptográfica;
- identificador da chave;
- instante de emissão opcional;
- campos reservados e regras de extensão.

O instante não determina ordem; o tamanho do prefixo é a referência de sequência. Versões e algoritmos desconhecidos devem ser rejeitados.

### Assinatura

A assinatura cobre uma codificação canônica e versionada de todos os campos relevantes. O verificador recebe chave pública e política de confiança por canal explícito. Validade matemática não demonstra, sozinha, que a chave pertence a determinada pessoa ou instituição.

## 6. Invariantes normativos

- **HER-VCORE-I001 — Append-only:** transição válida só acrescenta eventos.
- **HER-VCORE-I002 — Sequência:** cada evento confirmado ocupa posição única e monotônica.
- **HER-VCORE-I003 — Canonicalização:** entrada lógica válida possui codificação canônica inequívoca por versão.
- **HER-VCORE-I004 — Integridade:** alteração dos bytes comprometidos é detectada.
- **HER-VCORE-I005 — Inclusão:** prova válida demonstra que evento pertence ao checkpoint indicado.
- **HER-VCORE-I006 — Continuidade:** prova válida demonstra relação append-only entre checkpoints compatíveis.
- **HER-VCORE-I007 — Autenticidade:** checkpoint só é aceito como assinado quando a assinatura valida sob a chave fornecida e política aplicável.
- **HER-VCORE-I008 — Separação de domínio:** hashes e assinaturas de tipos diferentes não se confundem por falta de domain separation.
- **HER-VCORE-I009 — Fail closed:** prova malformada, incompleta ou incompatível nunca é aceita.
- **HER-VCORE-I010 — Verificação offline:** prova autocontida pode ser verificada sem conexão ao servidor.
- **HER-VCORE-I011 — Limites:** entrada adversarial não causa overflow, leitura fora de faixa ou alocação ilimitada.
- **HER-VCORE-I012 — Semântica honesta:** inclusão, consistência, assinatura, autoria, veracidade e completude são afirmações distintas.

## 7. Modelo de ameaças

Testar alteração de evento, payload, hash, índice e metadados; prova truncada, reordenada ou duplicada; checkpoint assinado com campos diferentes dos exibidos; assinatura inválida; chave errada; algoritmo ou versão desconhecidos; troca de domínio; checkpoints conflitantes; checkpoint antigo apresentado como atual; servidor que omite eventos ou apresenta visões distintas; falhas de processo e armazenamento.

### Limite: omissão e split view

Uma prova de inclusão isolada não prova que o servidor revelou todos os eventos. Um servidor pode produzir visões diferentes para clientes diferentes, salvo mecanismos adicionais de testemunho, gossip, publicação externa ou consistência verificável entre checkpoints.

O core prova somente as propriedades de inclusão e consistência que o protocolo formalizado suporta. Não presumir proteção global contra omissão, equivocation ou split view.

## 8. Estratégia de verificação

**Modelo formal:** sequência abstrata, transições append, árvore/estrutura criptográfica, checkpoints e predicados de inclusão, consistência e autenticidade.

**Testes executáveis:** property-based testing da canonicalização; vetores públicos para hash e assinatura; provas válidas e adulteradas; fuzzing de parser/checkpoint/verifier; testes de transição e compatibilidade.

**Provas formais:** propriedades de funções puras; rejeição de estruturas fora do domínio; invariantes de sequência; refinamento entre implementação concreta e predicados abstratos. Hipóteses criptográficas devem ser declaradas, não “provadas” pelo projeto.

**Integração:** verificar artefatos de checkout limpo e identificar toda parte trusted, FFI, syscall e dependência externa.

### Rattle / AnTT

Rattle pode ser avaliado em canonicalização, validação de estruturas e transições abstratas. Não é dependência de produção até maturidade, cobertura, compilador, backends e trusted computing base serem auditados.

Fixar versão/commit, reproduzir provas em CI e declarar precisamente o escopo. Contratos FFI tratados como axiomas não provam o comportamento do código externo.

## 9. Organização proposta

```text
verified-core/
  README.md
  SPEC.md
  model/
    event-log.md
    merkle-and-checkpoints.md
    threat-model.md
  crates/
    hvc-types/
    hvc-canonical/
    hvc-hash/
    hvc-log-model/
    hvc-tree/
    hvc-checkpoint/
    hvc-signature/
    hvc-verify/
  proofs/
    canonical/
    append-only/
    inclusion/
    consistency/
  tests/
    vectors/
    properties/
    adversarial/
    fuzz/
  verification/
    assumptions.md
    coverage.md
    proof-matrix.md
```

Implementar isoladamente, sem substituir os crates existentes numa única alteração. O verificador offline deve compilar sem iniciar o servidor nem abrir a base original.

## 10. Critérios de aceitação

1. HER-VCORE-I001 a I012 rastreados para testes ou provas.
2. Formatos de evento, prova e checkpoint documentados byte a byte e versionados.
3. Vetores reproduzíveis em duas implementações independentes do verificador.
4. Provas válidas e adulteradas produzem resultados determinísticos.
5. Verificador offline não importa servidor, storage ou rede.
6. Política de confiança de chaves é explícita.
7. CI reproduz testes, fuzz smoke tests e provas formais.
8. Limites e comportamento para versões desconhecidas documentados.
9. Cobertura das provas e trusted computing base publicados.
10. Revisão independente confirma correspondência entre protocolo, código e alegações.

Validar assinatura isolada não prova o histórico inteiro. Inclusão não prova completude. Hash não prova autoria.

## 11. Fases

- **F0:** formalizar eventos, estado, hashes, provas e checkpoints.
- **F1:** canonicalização e vetores.
- **F2:** árvore criptográfica e domain separation.
- **F3:** verificador offline e testes adversariais.
- **F4:** assinaturas e continuidade de checkpoints.
- **F5:** refinamento formal ↔ Rust.
- **F6:** integração no HeraclitusDB atrás de feature flag.
- **F7:** auditoria independente e decisão de produção.

## 12. Compatibilidade, privacidade e status

Mudanças em canonicalização, algoritmo, domain separation ou semântica de prova exigem nova versão ou regra formal de compatibilidade. Verificador rejeita versões desconhecidas.

O core não define sozinho política LGPD. Remoção de conteúdo, pseudonimização, criptografia por titular e retenção pertencem a camada própria. Permanência de hashes/provas após remoção não equivale automaticamente a anonimização. Prova de integridade não garante disponibilidade nem legibilidade do conteúdo.

| Item | Estado inicial |
|---|---|
| Especificação | Publicada como proposta |
| Modelo matemático completo | Pendente |
| Implementação isolada | Pendente |
| Vetores de teste | Pendente |
| Testes adversariais/fuzzing | Pendente |
| Provas formais reproduzíveis | Pendente |
| Refinamento Rust ↔ modelo | Pendente |
| Auditoria independente | Pendente |
| Aprovação para produção | Não concedida |

**Vocabulário obrigatório:** “especificado” = requisitos documentados; “testado” = testes executados; “verificado formalmente” = prova reproduzível com escopo identificado; “auditado” = revisão independente documentada.
