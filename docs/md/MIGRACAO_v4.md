# Passar da versão 3 para a 4

A base abre sem conversão. O que muda é o que vem ligado, o que o servidor recusa, e
os programas à volta. Leia as três listas; a primeira é a que pode parar um serviço.

## Antes

1. Faça uma cópia dos dados e outra das chaves, com a versão que tem.
2. Pare o servidor.
3. Instale a 4 ([installation.md](../runbooks/installation.md)). Se a 3 foi instalada
   pelos scripts antigos do Windows, ver o fim deste guia.
4. Arranque e leia o log do arranque: ele diz o que vai construir e o que falta.

**Voltar atrás:** a 3.0.6 e a 3.1.0 abrem e leem uma base onde a 4 gravou, com e sem
cifra, incluindo lotes e registros com validade, e a 4 volta a abri-la depois. Enquanto
estiver na 3 não há comprovantes, e um lote interrompido por um corte de energia pode
ficar a meio. Faça a cópia na mesma.

O primeiro arranque constrói a árvore de histórico aos poucos, com o servidor já a
atender: ocupa 63 bytes por registro, e as provas de registros antigos só saem depois de
ela lá chegar.

## 1. O que pode impedir o arranque

| o que acontece | porquê | o que fazer |
|---|---|---|
| `unknown field` | uma chave da configuração com o nome errado passava em silêncio | corrija o nome; estão todas em `config.toml.example` |
| um valor de ambiente é recusado | `HERACLITUS_ENCRYPTION=sim` deixava a cifra desligada sem avisar | use `true` ou `false` |
| a configuração pede um módulo que a edição não traz | a edição por omissão é só o núcleo | instale a completa, ou tire o módulo |
| `[replication]`, `flight_addr`, lakehouse ou `distill` num servidor que não os traz | eram ignorados: um nó de um cluster servia sozinho | use a edição completa, ou compile com a feature indicada |
| cifra em repouso com `[replication]` | o diário do consenso guarda os registros em claro | escolha um dos dois |
| falta a pasta das chaves numa base cifrada | criava outra, e o conteúdo antigo deixava de se ler | reponha a cópia das chaves |
| faltam no log registros confirmados | arrancava sem eles | `heraclitus recover-tail` mostra o que falta; ou reponha a cópia |

Depois de um corte de energia já não é preciso fazer nada: bytes estragados que nunca
chegaram a ser confirmados vão para a quarentena, e o servidor arranca.

## 2. O que vem diferente

**Só o núcleo.** Gravar, consultar, provar, `WHY`, `AS OF`, histórico, auditoria. A busca
por texto e vetores, o grafo de relações, o módulo de segurança e o de agentes de IA estão
na edição completa, e só ligam se a configuração pedir:

```toml
modules = ["search", "graph", "soc", "agent"]
```

Uma operação de um módulo desligado responde com o nome dele. O que esses módulos já
gravaram continua no log, e os índices refazem-se quando os ligar.

**Durabilidade.** `fsync` passa a `shared`: uma gravação só se confirma depois de estar no
disco. O valor de antes confirmava primeiro e escrevia 5 ms depois, e um corte de energia
podia levar esses registros. Quem grava com um só escritor, um registro de cada vez, nota a diferença;
quem preferir o de antes escreve `fsync = { mode = "group_commit", interval_ms = 5 }`.

**Auditoria.** Pedidos recusados ficam no log. O rasto da auditoria só o leem os papéis
`auditor` e `admin`. Com `audit_queries` ligado, uma leitura que não consiga ficar
registrada não é entregue.

**Limites.** Há um teto de 4096 ligações, e de 1024 pedidos em curso por cliente. Desde a
6.0.1 são também 256 ligações por endereço e 500 pedidos por segundo por credencial. Quem
passa recebe `RESOURCE_EXHAUSTED`, ou 429, e quanto esperar. Mudam-se em
`[client_limits]`.

**Consola de agentes.** Escuta em `127.0.0.1`, e fora dele exige credencial.

**Contentor.** A imagem cria TLS e credenciais na primeira vez, num volume à parte. O
compose e o chart publicam só o gRPC.

**Chaves de idempotência.** Numa credencial com alcance, a chave é só dela: a mesma chave
noutro alcance é outra.

**Titulares.** O `agent_id` continua a ser a etiqueta da chave de cada titular, e legível no
disco. Se lá põe CPF, passe a usar `heraclitusdb.pseudonym` ou `--pseudonym-key-file` no
`heraclitus-carontes`. O que já está gravado fica como está.

**Tipos reservados.** `IntegrityAlert` e `PrivacyErasureReceipt` só o servidor os grava.

**Uma chave de assinatura.** Fica em `<data_dir>/signing`. Quem a lê assina como a base:
guarde-a na cópia das chaves, e em produção ponha-a noutro disco com `signing_dir`.

## 3. Programas e scripts

| antes | agora |
|---|---|
| `windows/heraclitus-backup.ps1` | `heraclitus backup create`, `keys`, `verify`, `restore`, com o servidor ligado, em qualquer sistema |
| `heraclitus-service.ps1`, `heraclitus-production.ps1`, `deploy-local-homologation.ps1` | `windows/instalar.ps1` |
| `packaging/install.py` | `packaging/instalar.sh`, com `--pasta DIR` para instalar sem root |
| `heraclitus top` com senha por omissão | peça-a com `--pass-file` |
| credenciais iniciais com os nomes `forge-writer` e `security-admin` | `writer` e `admin`; as que já existem ficam como estão |
| `connect(..., root_certificates=...)` sem `tls=True` ligava em claro | liga com TLS |
| erros do cliente Python só com texto | têm `code`, `retryable` e `condition_failed` |

O cliente Python passa à versão 2.0.0. Os clientes gRPC da 3 continuam a funcionar: o
protocolo só ganhou campos.

Num registro cifrado cuja chave não está na base, o conteúdo aparece como `[key missing]`;
`[shredded]` fica só para o que foi apagado de propósito.

## Cluster

Todos os nós têm de estar na 4 antes de alguém usar lotes, condições ou `valid_from`: um
nó da 3 não os sabe aplicar. Pare a gravação, atualize os seguidores e por fim o líder.

Cada nó assina com a sua chave, e um comprovante confere-se com a do nó que o deu.

`[replication] peers` já se escreve no ficheiro de configuração; antes só por variáveis de
ambiente.

## Windows: uma instalação da versão 3

O `instalar.ps1` não mexe num serviço que não instalou. Para passar para ele, no PowerShell
como Administrador:

```powershell
# 1. A configuração antiga estava em variáveis da máquina. Anote-as:
[Environment]::GetEnvironmentVariables('Machine').GetEnumerator() | Where-Object Name -like 'HERACLITUS_*'

# 2. Tire o serviço (não toca nos dados).
Stop-Service HeraclitusDB; sc.exe delete HeraclitusDB

# 3. Instale. Fica uma base nova e vazia; pare-a.
.\instalar.ps1; Stop-Service HeraclitusDB

# 4. Aponte C:\ProgramData\HeraclitusDB\heraclitus.toml para a base antiga, com os valores
#    do passo 1: data_dir, credentials_file, encryption_at_rest. Dê à conta do serviço
#    acesso à pasta, e apague as variáveis: mandam mais do que o ficheiro.
icacls D:\HeraclitusDB\data /grant 'NT SERVICE\HeraclitusDB:(OI)(CI)M'
Start-Service HeraclitusDB
```

`encryption_at_rest` tem de ficar como estava. Ligá-la numa base em claro só cifra o que
vier a seguir; para cifrar o que já lá está, `heraclitus migrate-encrypt`.
