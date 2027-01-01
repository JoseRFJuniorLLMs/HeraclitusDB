# Bancos isolados e retenção (versão 5)

O que se decidiu antes de escrever o código, e porquê. As duas partes são
independentes; estão juntas porque a retenção é uma política de cada banco.

## 1. Um banco por órgão, no mesmo servidor

**Cada banco é uma instância completa**: pasta própria, log próprio, árvore de
histórico e chave de assinatura próprias, chaves de cifra próprias, índices,
limites e retenção próprios. Não há uma coluna "órgão" a filtrar: uma consulta num
banco não tem como chegar aos arquivos de outro.

```
data_dir/                  o banco "principal", o de sempre
data_dir/bancos/<nome>/    cada um dos outros, com a mesma disposição
```

* **Quem tem uma base da 3 ou da 4 não muda nada**: ela é o banco principal.
* **Escolher o banco**: `heraclitus-database: <nome>` nos metadados gRPC,
  `X-Heraclitus-Database` no HTTP, `--database` na linha de comando, `database` nos
  clientes. Sem isso é o principal, ou o único banco da credencial, se ela só tiver
  um. Pedir um banco em que a credencial não entra dá a mesma resposta, exista ele ou
  não.
* **Quem entra onde**: a credencial diz os bancos (`databases`). Uma credencial
  antiga, sem esse campo, continua a ver só o principal. `"*"` com o papel `admin` é
  quem administra o servidor: só essa cria e suspende bancos. Quem é `admin` de um
  banco gere os usuários que só entram nele.
* **Criar, suspender e reactivar** faz-se com o servidor ligado. A lista de bancos e
  a de usuários são registros do banco principal: ficam no histórico, com quem
  mandou, e num cluster chegam a todos os nós pelo mesmo consenso.
* **Bloquear um usuário** vale no pedido seguinte, e fecha as subscrições que ele
  tenha abertas. O token só existe na resposta a quem o criou; o registro guarda o
  hash. A última credencial que administra o servidor não se bloqueia.
* **A cópia de segurança** de um servidor leva todos os bancos, cada um na sua pasta e
  com as suas chaves à parte; a de um só restaura-se sozinha.
* **Apagar um banco** não existe. Suspende-se; quem quiser os arquivos fora do
  disco tira-os à mão, depois de o suspender. Uma função que apaga provas de uma
  vez não é uma função deste programa.
* **Num cluster** cada banco tem o seu grupo de consenso, sobre a mesma porta: a
  mensagem diz de que banco é. Um banco lento ou parado não prende os outros.

O que se partilha: o processo, a porta e a memória. Um banco não lê o outro, mas
pode gastar a máquina dos dois; os limites por banco servem para isso.

## 2. Retenção: o conteúdo sai, a prova fica

O que a árvore de histórico guarda de cada registro é um hash. Por isso pode-se
deitar fora o conteúdo sem mexer em nenhuma prova: a folha fica onde estava, a raiz
é a mesma, e quem guardou uma cópia do registro continua a conseguir provar que ele
esteve no LSN tal.

**Casca** é o que fica de um registro descartado: LSN, instante, identificador e o
hash canónico que ele tinha. O segmento é reescrito com cascas no lugar dos
registros que saíram e publicado como mais uma geração física; a raiz do segmento
tem de dar a mesma, senão a troca é recusada. A geração antiga é apagada do disco.

* **Quem manda é uma regra do banco**: tipo de registro ou atributo, e dias. Sem
  regras nada sai. O que uma regra não cobre fica.
* **O que nunca sai**: o que está sob suspensão legal, o que uma obrigação activa
  manda guardar, o rasto da auditoria, os registros que descrevem bancos, usuários e
  retenção, e o que ainda está no segmento aberto. Um lote tudo-ou-nada só o é ao
  gravar: a retenção vê cada registro por si.
* **Cada passagem é um registro**: antes de tocar no disco grava-se
  `RetentionApplied`, com a regra, o intervalo, quantos registros e o hash da lista
  deles. Num cluster é esse registro que faz cada nó descartar o mesmo.
* **Uma casca sem esse registro é um alarme.** Quem tiver acesso ao disco pode trocar
  um registro por uma casca, e a raiz não muda. Por isso o vigia confere que cada
  casca está coberta por uma passagem gravada no log, e o log é assinado.
* **Ler um registro descartado** devolve um registro do tipo `Discarded` com o hash,
  nunca "não existe". As consultas normais não o mostram.
* **Da ordem em diante não se lê**: as consultas, as buscas, o SQL, a exportação e a
  leitura da camada fria deixam logo de mostrar o que saiu, mesmo com o conteúdo ainda
  no disco. As relações do grafo temporal e as entidades tiradas desses registros saem
  quando os seus índices acabam de se refazer.
* **Os índices** são refeitos sem o que saiu, antes do log. Num cluster com um nó
  parado, o log espera por ele e os índices não. As **cópias de segurança** antigas
  continuam a ter o conteúdo: a retenção delas é de quem as guarda.

O que isto não promete: que os bytes não se recuperam do disco com ferramentas
forenses. Para isso existe a cifra por titular com destruição da chave.

## 3. Comandos

```
heraclitus database list | create <nome> | suspend <nome> | resume <nome>
heraclitus user list
heraclitus user create <nome> --role writer --in saude --token-to ana.token
heraclitus user block | unblock | remove <nome>
heraclitus user token <nome> --token-to novo.token
heraclitus retention list | preview | run
heraclitus retention set <nome> --days 3650 [--kind Tipo] [--only atributo=valor]
heraclitus retention remove <nome>
```

Todos aceitam `--server`, `--token-file` (ou `HERACLITUS_TOKEN`), `--ca` e
`--tls-name`; `retention` aceita também `--database`. Por baixo são operações do RPC
`Admin`, com os mesmos nomes (`database-create`, `user-block`, `retention-set`), para
quem as quiser chamar de um programa. As regras de retenção aplicam-se sozinhas de
hora a hora (`retention_interval_secs`).
