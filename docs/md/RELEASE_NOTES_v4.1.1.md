# HeraclitusDB v4.1.1

Data: 2027-01-01. Só para Linux. Recomendamos a atualização a quem usa a 4.1.0.

O formato da base, a configuração e a API não mudam em relação à [4.1.0](RELEASE_NOTES_v4.1.0.md).

## O que foi corrigido

- **Instalação.** A 4.1.0 saiu sem os arquivos da versão, e o comando de instalação do README não
  os encontrava. A montagem ainda esperava pelos pacotes de Windows, que deixaram de existir.
- **Proteção do acesso local.** O REST, o painel e o gateway de agentes, quando só escutam a própria
  máquina, recusam pedidos dirigidos a outro endereço. A comparação era feita pelo texto e aceitava
  alguns nomes que não são desta máquina. Agora compara o endereço de verdade.
- **Gravações paradas durante o salvamento dos índices.** De tempos em tempos o banco salva os
  índices no disco, e até aqui as gravações esperavam por isso. Agora elas continuam enquanto
  o índice da busca e o grafo são salvos. Com 2 milhões de registros, na mesma máquina, a maior
  espera caiu de 6,1 para 0,4 segundo. Com 10 milhões, a maior espera foi de 0,55 segundo, e a
  memória do servidor ficou em 1,4 GB. Essas medidas são de bases sem cifra em repouso; com ela,
  veja a [limitação conhecida](#limitação-conhecida).
- **Registro fora da busca depois de uma queda.** Na 4.1.0, uma queda logo depois de o banco levar
  uma parte do índice para o disco podia deixar um registro fora da busca por atributo. O registro
  continuava guardado e com a prova dele. Mas a busca não o encontrava, e o reenvio do mesmo pedido
  podia gravá-lo outra vez. Quem teve quedas com a 4.1.0 deve [refazer o índice](#como-refazer-o-índice).
- **Ordem das versões na entrada do PostgreSQL.** Se o PostgreSQL caía no momento em que o
  `heraclitus-carontes` lia a fila, algumas mudanças podiam chegar depois de outras mais novas, e a
  última versão de um documento podia ficar errada. Nenhuma mudança se perdia. Agora a leitura que
  falha recomeça do início e a ordem se mantém. As versões que já entraram fora de ordem continuam no
  histórico como estão.
- **Testes.** O teste do alcance por órgão não acompanhava a proteção do acesso local e
  parava a bateria no meio.

## Como refazer o índice

Só é preciso em bases que passaram por quedas com a 4.1.0. Os registros não mudam: o banco lê todos
de novo e monta o índice do zero.

1. Instale a 4.1.1 e pare o servidor: `sudo systemctl stop heraclitusdb`.
2. Apague o índice, dentro da pasta de dados:

   ```bash
   sudo find /var/lib/heraclitusdb/views -maxdepth 1 -type f \
     \( -name 'attr_index.bin' -o -name 'attr_seg_*.bin' \) -delete
   ```

3. Ligue o servidor: `sudo systemctl start heraclitusdb`. A primeira partida demora mais, porque relê
   a base inteira.

Com vários servidores, faça um de cada vez e espere cada um voltar antes de passar ao seguinte.

## Limitação conhecida

Com a cifra em repouso, o índice da busca por atributo não vai para o disco: ele fica inteiro na
memória e cresce com a base. **A instalação padrão liga essa cifra.** Com 2 milhões de registros
cifrados, todos conferidos, a maior espera foi de 0,5 segundo e o servidor usou 1,6 GB de memória.
Cresce perto de 0,7 GB por milhão de registros. Por essa conta, 10 milhões pediriam de 7 a 8 GB; é
uma estimativa, não uma medida. Reserve memória para isso em bases cifradas grandes. A correção fica
para uma versão seguinte.
