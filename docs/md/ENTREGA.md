# Entrega a outros sistemas

O `heraclitus-delivery` leva cada registro da base para outro sistema, na ordem em que foi gravado, e só
avança depois de o outro lado confirmar. Se a base, a rede, o destino ou ele próprio cair, retoma onde
parou. Nenhum registro é pulado.

É opcional e roda à parte. O servidor não muda e continua sem saber quem recebe.

Há dois destinos: um endereço HTTP seu e uma tabela no PostgreSQL. Basta uma credencial de papel
`reader`, e o alcance dela vale aqui: uma credencial que só vê um órgão só entrega registros desse
órgão. Só sai o que já está no disco da base.

## Por HTTP

```
heraclitus-delivery new-secret > segredo.txt
heraclitus-delivery webhook --server http://127.0.0.1:7474 --token-file leitor.token \
    --to https://sistema.exemplo/heraclitus --secret-file segredo.txt --state /var/lib/entrega
```

Cada pedido é um POST em JSON:

```json
{
  "type": "heraclitusdb.records",
  "timestamp": "2027-01-15T08:00:00.000Z",
  "data": {
    "database": "heraclitusdb/5e0c...",
    "records": [
      {
        "lsn": 41, "event_id": "01J...", "recorded_at": "2027-01-15T07:59:59.870Z",
        "agent_id": "app", "kind": "Pedido", "content": "aprovado",
        "attrs": {"orgao": "saude"}, "recorded_by": "sistema-a"
      }
    ]
  }
}
```

O que não é texto vem em `content_base64`, no lugar de `content`. `valid_from`, `valid_to`, `parents`,
`session_id`, `author` e `erased` só aparecem quando existem.

**Do lado de quem recebe, três regras:**

1. Confira a assinatura. Os cabeçalhos `webhook-id`, `webhook-timestamp` e `webhook-signature` seguem o
   [Standard Webhooks](https://www.standardwebhooks.com), que tem bibliotecas prontas em várias linguagens.
2. Responda 2xx só depois de guardar. É essa resposta que confirma.
3. Conte com repetições. Se a resposta se perder, o mesmo registro vem de novo: `database` com `lsn`
   identifica cada um, sem repetir.

| Resposta | O que acontece |
|---|---|
| 2xx | Confirmado, segue para os próximos. |
| 408, 425, 429, 5xx ou nenhuma | Tenta de novo, com espera crescente até 30 segundos, ou a que o `Retry-After` pedir. |
| 3xx, 401, 403, 404, 405, 407 | O endereço ou a credencial não servem. Continua tentando e avisa. |
| Outra 4xx | O destino recusou o conteúdo. O lote é repetido um a um, para achar qual foi. |

Um registro recusado segura a fila, porque passar à frente dele quebraria a ordem. Com `--park-after 5`,
depois de cinco recusas ele vai para `refused.jsonl`, na pasta de estado, com o motivo, e a entrega segue.

`--evidence` junta a cada lote o pacote de evidência assinado. Quem recebe confere com o
`heraclitus-verify`, sem falar com a base.

## No PostgreSQL

```
heraclitus-delivery postgres-sql > entrega.sql      # crie as tabelas com este arquivo
heraclitus-delivery postgres --server http://127.0.0.1:7474 --token-file leitor.token --dsn-file dsn.txt
```

Os registros entram em `heraclitus.records`, e a posição em `heraclitus.delivery`, na mesma transação. Por
isso cada um fica lá **uma só vez**, mesmo com quedas no meio. O arquivo gerado diz no fim as três
permissões de que a conta precisa. Ela não precisa apagar nem alterar registros.

Com o PostgreSQL em outra máquina, a ligação é sempre cifrada, e um servidor sem TLS é recusado: a senha e os
registros passariam abertos pela rede. Para aceitar isso em uma rede sua, escreva `sslmode=disable` no
endereço de ligação. Na mesma máquina, o TLS é opcional.

Um texto com o caractere nulo, que o PostgreSQL não aceita, vai em `content_bytes`. Com `--park-after`, o
que ele não aceitar de forma nenhuma fica em `heraclitus.refused`.

Dois programas com o mesmo `--name` não entregam em dobro: o segundo espera o primeiro sair. Outro
`--name` é outra entrega, desde o começo.

## Escolher o que vai

- `--kind Pedido` leva só um tipo, e `--attr orgao=saude` só os que têm esse atributo. Podem se repetir.
- `--from now` começa pelo que for gravado daqui em diante. Só vale na primeira vez.
- `--batch` é o máximo por entrega, 100 se não disser nada.

## Quando para

`--alert https://...` recebe um aviso quando a entrega está parada há mais de cinco minutos
(`--alert-after`), quando volta, quando um registro é posto de parte e quando ela precisa de alguém.

Ela para de vez, com código 1, quando continuar estragaria o destino:

- **A base foi restaurada de uma cópia antiga.** O destino já tem registros que ela não tem mais.
- **A base é outra.** Aponte para a certa, ou use outra pasta de estado ou outro `--name`.

Nos dois casos decida o que fazer com o destino antes de recomeçar. A posição está em `cursor.json` ou em
`heraclitus.delivery`.

`heraclitus-delivery status --state PASTA` mostra até onde já foi.

## O que saber antes

- **O que saiu, saiu.** Apagar um titular na base não apaga a cópia no destino. O recibo do apagamento
  também é entregue, como registro do tipo `PrivacyErasureReceipt`, para o destino fazer a parte dele.
- **A retenção** pode descartar um registro antes de ele ser entregue. Ele chega na mesma, com o tipo
  `Discarded` e sem conteúdo. A passagem que o descartou também é entregue, como `RetentionApplied`. Uma
  credencial com alcance não vê nenhum dos dois.
- **Em um cluster**, cada servidor tem o seu histórico. Aponte a entrega sempre para o mesmo.
- **Com a auditoria de consultas ligada**, os registros `AuditQuery` também são entregues, menos com
  `--evidence`, porque cada prova pedida criaria outro.
