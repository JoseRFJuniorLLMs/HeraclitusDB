# HeraclitusDB v6.0.1

Só para Linux. Recomendamos a atualização a quem usa a [6.0.0](RELEASE_NOTES_v6.0.0.md) ou qualquer versão
anterior. A base abre sem conversão e a API não muda. Uma coisa muda de fábrica: cada cliente passa a ter um
[limite de pedidos](#limites-de-pedidos).

## O que foi corrigido

- **Memória de uma base cifrada.** O instalador liga a cifra em repouso, e com ela o índice das consultas por
  atributo ficava todo na memória, que crescia com a base. Agora ele vai para o disco, cifrado, como já ia numa
  base sem cifra, e só a parte mais recente fica na memória. Com 2 milhões de registros do PostgreSQL, a
  memória máxima caiu de 1,6 para 1,1 GB.
- **Gravações paradas enquanto se apaga um titular.** Apagar uma pessoa relê a base inteira e refaz os índices, e
  até aqui ninguém gravava durante esse tempo. Com 1 milhão de registros, a maior espera de uma gravação caiu
  de 47,9 para 0,08 segundo. Quem pede o apagamento ainda espera por ele: 36 segundos na mesma base.
- **Retenção: o que já se mandou sair ainda aparecia.** Entre a ordem de descarte e a limpeza do disco, a busca por
  texto, a busca por vetor, o `/sql`, a exportação Arrow e a leitura da camada fria ainda mostravam esses registros.
  Agora deixam de mostrar na hora da ordem. Num cluster com um servidor parado, os índices em disco já não esperam
  por ele para largar o conteúdo; o histórico ainda espera.
- **Uma credencial gravava sem teto.** Os limites por cliente existiam, mas vinham desligados.
- **Consultas SQL caras**, na edição completa. Já eram interrompidas aos 30 segundos; agora
  `HERACLITUS_SQL_TIMEOUT_SECS` deixa apertar esse limite, e um teste confere que o trabalho para mesmo.
- **`heraclitus verify` e uma pasta mexida.** Se alguém trocar ou apagar o arquivo que diz qual é o catálogo
  atual, nenhum registro se perde e a conferência lê tudo, mas saía com 0. Agora avisa e sai com 3, também
  quando foi em outro banco da mesma pasta. O código 1 continua a ser para o que não confere.
- **Cliente de Python.** `shred` e `verify` desistiam aos 30 segundos numa base grande, embora o servidor
  terminasse o trabalho.

## Limites de pedidos

Quem atualiza sem ter `[client_limits]` na configuração passa a ter estes limites:

| Limite | Valor de fábrica |
| --- | --- |
| pedidos por segundo, por credencial e em cada banco | 500, com até 1.000 de uma vez |
| conexões por endereço | 256; as da própria máquina não contam |
| conexões ao todo (já existia) | 4.096 |
| pedidos ao mesmo tempo, por credencial e em cada banco (já existia) | 1.024 |

- **Um lote conta como um pedido.** A entrada do PostgreSQL grava milhares de registros por segundo com poucos
  pedidos, e não muda.
- **Quem passa pouco do ritmo espera a vez**, até um quarto de segundo, e não recebe erro.
- **Quem passa muito recebe `429`**, ou `RESOURCE_EXHAUSTED` no gRPC, com o tempo a esperar. O pedido recusado
  não chegou a correr, e repetir é seguro.
- **Atualize também os clientes** de Java, .NET, Node, Go, Python e Rust. Os novos esperam e repetem sozinhos; os
  anteriores devolvem o erro à aplicação.
- **Um proxy em outra máquina** junta muitos clientes no mesmo endereço. Nesse caso, suba
  `max_connections_per_ip`.

Para gravar mais do que isso com uma credencial só, envie em lotes ou suba `requests_per_second`. Zero é sem
limite.

## Licença dos clientes

Os clientes de Java, .NET, Node, Go e Python passam da GPL 2.0 para a Apache 2.0: uma aplicação de código fechado
pode usá-los sem abrir o código dela. O banco, o cliente de Rust e o `python-embedded`, que leva o banco dentro,
continuam na GPL 2.0. Os clientes que saíram com a 6.0.0 continuam como estavam.

## Voltar à 6.0.0

A base abre na 6.0.0. Se estiver cifrada, a 6.0.0 refaz o índice a partir do histórico no primeiro arranque e volta
a guardá-lo todo na memória.

## O que não foi testado

- Uma base cifrada com mais de 2 milhões de registros do PostgreSQL. Sem cifra, a medida vai até 10 milhões.
- Queda de energia de verdade. As quedas dos testes encerram os programas à força e copiam o disco no meio de
  uma gravação.
- Na edição completa, a busca, os vetores e o grafo temporal ocupam o dobro da memória enquanto se refazem
  depois de um apagamento.
