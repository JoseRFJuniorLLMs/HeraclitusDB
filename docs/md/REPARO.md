# Reparo do disco

Um disco pode devolver um byte diferente do que foi gravado, anos depois. O HeraclitusDB percebe, porque
relê a base inteira de tempos em tempos e confere cada registro. A partir da versão 6 ele também conserta,
se houver outra cópia do mesmo histórico.

**O que volta é exatamente o que foi gravado.** O banco guarda um resumo criptográfico de cada segmento.
Um segmento refeito só entra se der o mesmo resumo, venham os registros de onde vierem. Uma cópia errada
ou mal-intencionada não passa. O arquivo estragado não é apagado: fica de quarentena.

## Sozinho, em um cluster

Com três servidores, nada a fazer. Quando a conferência de um deles acha um segmento estragado, ele tenta,
nesta ordem:

1. outra versão do mesmo segmento no próprio disco;
2. os registros que faltam, pedidos aos outros servidores. O que ainda se lê é aproveitado.

A base continua atendendo enquanto isso. O estrago e o conserto vão para o diário do servidor e para as
métricas `heraclitus_scrub_failures` e `heraclitus_scrub_repairs_total`. No servidor que grava, ficam também
na própria base, como `IntegrityAlert`.

Os servidores só trocam registros com `transport = "grpc"` e mTLS, ou dentro do mesmo computador. Para
desligar o conserto e só avisar: `scrub_repair = false`.

**Um disco que estraga uma vez costuma estragar de novo.** Troque-o.

## À mão, com o servidor parado

Serve para um servidor sozinho com cópia de segurança, e também quando a base não abre mais porque falta um
arquivo:

```
heraclitus repair /var/lib/heraclitusdb --from /copias/dados/copia-2027-01-15
```

`--from` aceita uma cópia de segurança ou a pasta de dados de outro servidor do cluster, e pode se repetir. Se
cada cópia perdeu registros diferentes, juntas podem ter todos. Uma cópia antiga serve para tudo o que já
existia quando foi feita. Para um banco que não é o principal, aponte para a pasta dele, em
`bancos/<nome>`.

O comando diz, segmento a segmento, o que consertou. Se faltar algum registro, diz qual e termina com erro.

## Com a retenção

Quando a retenção descarta o conteúdo de um registro, fica o resumo dele. Quem mexesse no disco, ou uma cópia
mal-intencionada, poderia fazer o mesmo sem ordem nenhuma, e o resumo do segmento não mudaria. Por isso o
reparo só aceita um registro sem conteúdo se o próprio histórico tiver a ordem que o descartou. Sem ela, vai
buscar o conteúdo a outra cópia.

Em uma base cifrada, essas ordens só são lidas com as chaves, que o comando procura na pasta `keys` da base. Uma
cópia mais antiga pode trazer de volta conteúdo já descartado; a passagem seguinte da retenção o tira
outra vez.

## O que ele não faz

- Não inventa. Se nenhuma cópia tem o registro, ele está perdido, e a base diz isso em vez de responder errado.
- Não substitui a cópia de segurança: conserta segmentos, não uma base apagada. Para isso use
  `heraclitus backup restore`.
- Com o servidor parado, um registro do segmento ainda aberto só entra se a árvore de histórico confirmar que é
  o certo. Os gravados nos últimos segundos antes da falha podem não estar nela, e o comando diz a partir de qual.
  O começo do arquivo desse segmento também não se refaz. Num cluster, com o servidor ligado, nada disto se
  aplica.
