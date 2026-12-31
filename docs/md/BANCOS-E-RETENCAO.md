# Bancos isolados e retenção (versão 5)

O que se decidiu antes de escrever o código, e porquê. As duas partes são
independentes; estão juntas porque a retenção é uma política de cada banco.

## 1. Um banco por órgão, no mesmo servidor

**Cada banco é uma instância completa**: pasta própria, log próprio, árvore de
histórico e chave de assinatura próprias, chaves de cifra próprias, índices,
limites e retenção próprios. Não há uma coluna "órgão" a filtrar: uma consulta num
banco não tem como chegar aos ficheiros de outro.

```
data_dir/                  o banco "principal", o de sempre
data_dir/bancos/<nome>/    cada um dos outros, com a mesma disposição
```

* **Quem tem uma base da 3 ou da 4 não muda nada**: ela é o banco principal.
* **Escolher o banco**: `heraclitus-database: <nome>` nos metadados gRPC,
  `X-Heraclitus-Database` no HTTP, `--banco` na linha de comando, `database` nos
  clientes. Sem isso é o principal, ou o único banco da credencial, se ela só tiver
  um.
* **Quem entra onde**: a credencial diz os bancos (`databases`). Uma credencial
  antiga, sem esse campo, continua a ver só o principal. `"*"` é para quem
  administra o servidor.
* **Criar, suspender e reactivar** faz-se com o servidor ligado. A lista de bancos e
  a de utilizadores são registos do banco principal: ficam no histórico, com quem
  mandou, e num cluster chegam a todos os nós pelo mesmo consenso.
* **Apagar um banco** não existe. Suspende-se; quem quiser os ficheiros fora do
  disco tira-os à mão, depois de o suspender. Uma função que apaga provas de uma
  vez não é uma função deste programa.
* **Num cluster** cada banco tem o seu grupo de consenso, sobre a mesma porta: a
  mensagem diz de que banco é. Um banco lento ou parado não prende os outros.

O que se partilha: o processo, a porta e a memória. Um banco não lê o outro, mas
pode gastar a máquina dos dois; os limites por banco servem para isso.

## 2. Retenção: o conteúdo sai, a prova fica

O que a árvore de histórico guarda de cada registo é um hash. Por isso pode-se
deitar fora o conteúdo sem mexer em nenhuma prova: a folha fica onde estava, a raiz
é a mesma, e quem guardou uma cópia do registo continua a conseguir provar que ele
esteve no LSN tal.

**Casca** é o que fica de um registo descartado: LSN, instante, identificador e o
hash canónico que ele tinha. O segmento é reescrito com cascas no lugar dos
registos que saíram e publicado como mais uma geração física; a raiz do segmento
tem de dar a mesma, senão a troca é recusada. A geração antiga é apagada do disco.

* **Quem manda é uma regra do banco**: tipo de registo ou atributo, e dias. Sem
  regras nada sai. O que uma regra não cobre fica.
* **O que nunca sai**: o que está sob suspensão legal, o rasto da auditoria, os
  registos que descrevem bancos, utilizadores e retenção, e o que ainda está no
  segmento aberto. Um lote tudo-ou-nada sai inteiro ou não sai.
* **Cada passagem é um registo**: antes de tocar no disco grava-se
  `RetentionApplied`, com a regra, o intervalo, quantos registos e o hash da lista
  deles. Num cluster é esse registo que faz cada nó descartar o mesmo.
* **Uma casca sem esse registo é um alarme.** Quem tiver acesso ao disco pode trocar
  um registo por uma casca, e a raiz não muda. Por isso o vigia confere que cada
  casca está coberta por uma passagem gravada no log, e o log é assinado.
* **Ler um registo descartado** devolve um registo do tipo `Discarded` com o hash,
  nunca "não existe". As consultas normais não o mostram.
* **Os índices** são refeitos sem o que saiu. As **cópias de segurança** antigas
  continuam a ter o conteúdo: a retenção delas é de quem as guarda.

O que isto não promete: que os bytes não se recuperam do disco com ferramentas
forenses. Para isso existe a cifra por titular com destruição da chave.
