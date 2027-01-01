# HeraclitusDB v4.1.1

Data: 2027-01-01. Só para Linux. Recomendamos a atualização a quem usa a 4.1.0.

O formato da base, a configuração e a API não mudam em relação à [4.1.0](RELEASE_NOTES_v4.1.0.md).

## O que foi corrigido

- **Instalação.** A 4.1.0 saiu sem os arquivos da versão, e o comando de instalação do README não
  os encontrava. A montagem ainda esperava pelos pacotes de Windows, que deixaram de existir.
- **Proteção do acesso local.** O REST, o painel e o gateway de agentes, quando só escutam a própria
  máquina, recusam pedidos dirigidos a outro endereço. A comparação era feita pelo texto e aceitava
  alguns nomes que não são desta máquina. Agora compara o endereço de verdade.
- **Testes.** O teste do alcance por órgão não acompanhava essa proteção e parava a bateria no meio.
