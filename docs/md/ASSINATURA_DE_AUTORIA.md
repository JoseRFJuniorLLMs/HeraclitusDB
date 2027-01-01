# Assinatura de quem enviou

O banco já prova que um registro está no histórico e não mudou. Quem o gravou fica escrito, mas é o
servidor que o diz: quem controla o servidor, ou roubou um token, pode gravar em nome de outra pessoa.

Com a assinatura de autoria, cada pessoa ou sistema assina o que envia com uma chave que só ele tem. O
servidor confere antes de gravar, e a assinatura fica dentro do registro. Quem recebe a prova confere a
autoria sem acreditar no servidor.

É opcional e vem **desligada**. Desligada, nada muda, e um pedido assinado é recusado com um aviso, em
vez de se perder a assinatura em silêncio.

**Não é uma assinatura qualificada nem ICP-Brasil.** É a chave que a sua instituição reconhece como
sendo daquela pessoa. Quem precisa de um certificado ICP-Brasil junta o documento já assinado ao conteúdo
do registro.

## Quem são as partes

- **Autor.** A pessoa ou o sistema que envia. Tem um nome, como `maria.silva` ou `sistema-protocolo`, e
  uma chave privada que nunca sai do computador dele. Um nome tem uma chave ativa de cada vez. Quem usa
  dois aparelhos usa dois nomes, como `maria.silva/celular`.
- **Quem inscreve.** A área da instituição que diz "esta chave é da Maria". Tem uma chave própria, e a
  parte pública dela vai na configuração do servidor e para quem confere provas. Guarde-a fora do
  servidor: quem a tem pode inscrever qualquer pessoa.
- **O servidor.** Confere e grava. Não tem nenhuma das duas chaves, e não consegue inscrever ninguém.

O nome do autor fica no histórico para sempre. Prefira a matrícula ao nome da pessoa.

## A vida de uma chave

Cada mudança é uma declaração assinada, gravada no próprio histórico, na mesma árvore que os outros
registros. Não há uma lista de chaves à parte que alguém pudesse editar.

| acontece | declaração | quem assina |
|---|---|---|
| a pessoa começa | `enroll` | a chave nova e quem inscreve |
| troca de rotina | `rotate` | a chave antiga e a nova |
| perda, roubo ou saída | `revoke` | quem inscreve, ou a própria chave |

- **Troca.** Quem tem a chave ativa troca-a sozinho, sem esperar por ninguém: a identidade já foi
  conferida na inscrição.
- **Perda.** Quem perdeu a chave não assina a troca. Quem inscreve cancela a antiga e inscreve a nova.
- **Roubo.** Quem inscreve cancela, com a data desde quando se desconfia. O que foi assinado desde essa
  data continua no histórico, porque nada se apaga, e passa a aparecer como **duvidoso**. Se o ladrão já
  tiver trocado a chave, cancela-se a que estiver ativa: o cancelamento é do nome, e a data vale para
  todas as chaves dele.
- **Depois de cancelada**, uma chave não volta. O nome só volta a assinar com uma inscrição nova.

Cada declaração diz qual foi a anterior desse nome (o LSN dela) e em que base vale. Por isso ninguém
consegue repetir uma inscrição antiga para ressuscitar uma chave cancelada, nem levá-la para outra base, e
duas mudanças ao mesmo tempo não entram ambas.

## De quem era a chave em cada data

É a ordem do histórico que decide, e não os relógios. Um registro assinado vale se, **na posição em que
foi gravado**, a chave era a ativa daquele nome. O servidor confere isto no mesmo instante em que grava: um
registro nunca entra depois do cancelamento da chave que o assinou, nem com vários servidores.

Ficam três horas em cada registro assinado: a que o autor assinou, a que o servidor gravou e, com
testemunhas, a que outra instituição viu. Se a primeira estiver muito longe das outras, vê-se.

## Como fica assinado

O autor assina, com Ed25519, este texto:

```text
heraclitusdb authorship v1
<a base, como está na chave pública dela>
author <nome>
submission <a chave de idempotência do envio>
sha256 <resumo do envio, em base64>
time <milissegundos desde 1970>
```

O resumo cobre tudo o que o autor enviou: agente, sessão, tipo, conteúdo, vetor, atributos, causas e as
datas de validade. O cálculo está em [FORMATO_DAS_PROVAS.md](FORMATO_DAS_PROVAS.md), seção 7.

- **A base** está no texto para que a assinatura não sirva em outra. Quem assina usa a chave pública da
  base que recebeu por outro canal, e não o que o servidor disser.
- **O envio** é obrigatório e único por autor. Se alguém capturar um pedido assinado e o reenviar, o
  servidor devolve o registro que já existe, mesmo que venha com outra credencial.

## Ligar

No servidor:

```toml
[authors]
# A chave pública de quem inscreve. Pode ter mais de uma.
registrars = ["orgao.exemplo/registro+1f2e3d4c+AWx..."]
# Tipos que só entram assinados. "*" são todos. Sem esta linha, assina quem quiser.
require = ["Decisao", "Despacho"]
```

O programa é o `heraclitus-author`:

```
# Quem inscreve, uma vez
heraclitus-author new-key registro.key --name orgao.exemplo/registro

# A Maria: cria a chave e faz o pedido
heraclitus-author new-key maria.key --name maria.silva
heraclitus-author enroll --key maria.key --server http://127.0.0.1:7474 > pedido.txt

# Quem inscreve confere de quem é o pedido, assina e grava
heraclitus-author approve pedido.txt --key registro.key --id 1f2e3d4c \
    --server http://127.0.0.1:7474

# A Maria envia
heraclitus-author send despacho.json --key maria.key --database-key @chave-da-base.txt \
    --server http://127.0.0.1:7474

# Mais tarde
heraclitus-author rotate --key maria.key --new-key maria-2027.key --server ...
heraclitus-author revoke maria.silva --key registro.key --since 2027-03-01T00:00:00Z --server ...
heraclitus-author keys maria.silva --server ...
```

O `--id` são os oito caracteres que o `enroll` mostrou à Maria. Peça-os a ela, por telefone ou em pessoa,
e não por quem trouxe o arquivo: é aqui que a chave passa a valer por ela. Com o `--id` errado, o programa não
assina.

A chave da base (`chave-da-base.txt`) é a que o comando `heraclitus signing key` mostra.

`heraclitus-author sign` só assina, sem rede, e devolve o JSON para enviar por `POST /v1/events`. Serve para
qualquer linguagem. Em Rust, `heraclitus_author::assinar` faz o mesmo. Por HTTP, `POST /v1/authors` recebe uma
declaração e `GET /v1/authors/maria.silva` devolve as chaves que ela já teve.

Uma data de validade em um evento assinado tem de trazer o fuso (`2026-03-10T00:00-03:00`): sem ele, quem
decidia a data era o servidor, e não quem assinou.

Em um cluster, cada servidor tem a sua chave e o seu nome. Dê à base um nome comum em `[authors] database`, igual
em todos, e use-o em `--database-key`. Quem confere junta `--author-database` com esse nome.

Se o servidor tiver vários bancos, uma assinatura feita para um não serve em outro. Cada banco tem o nome que
está na chave pública dele. Com `[authors] database`, o dos outros bancos leva também o nome do banco:
`orgao/base/saude`.

## Conferir

O pacote de evidência de um registro assinado já traz as declarações da chave do autor. Quem confere junta
a chave de quem inscreve:

```
heraclitus-verify prova.json --key @chave-da-base.txt --registrar @chave-do-registro.txt
```

Sem `--registrar` a assinatura é conferida na mesma, e o resultado avisa que ninguém confirmou de quem é a
chave.

## O que isto não prova

- **Que a pessoa leu ou concordou.** Prova que a chave dela assinou. Um programa instalado por outro no
  computador dela também a usaria.
- **Que não há um cancelamento posterior.** O pacote traz as declarações que o servidor mostrou. Um
  servidor desonesto pode esconder uma mais recente. `heraclitus-author keys`, perguntado por outra pessoa,
  ou uma cópia da base, desfazem a dúvida.
- **A hora da assinatura.** É a do computador do autor. A do servidor e a da testemunha estão ao lado.
- **Nada sobre registros sem assinatura**, que continuam a entrar se o tipo não estiver em `require`. O
  `require` vale para o que os clientes gravam. Os registros que o próprio servidor produz, como a
  auditoria, não são assinados.

## Apagar os dados de uma pessoa

Com cifra em repouso, a assinatura e o nome do autor ficam cifrados com o registro. Apagar o titular do
registro apaga também quem o assinou. As declarações de chaves não são de nenhum titular e ficam: sem elas,
nenhuma assinatura daquele autor se conferia mais. É mais uma razão para usar a matrícula.
