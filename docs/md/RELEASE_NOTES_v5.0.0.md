# HeraclitusDB v5.0.0

Data: 2027-01-01. Traz tudo o que saiu na [4.1.0](RELEASE_NOTES_v4.1.0.md) e na
[4.1.1](RELEASE_NOTES_v4.1.1.md). A base da versão 3 e a da 4 abrem sem conversão. Quem vem da 3 deve ler
antes o [guia de migração](MIGRACAO_v4.md).

**Plataforma:** Linux de 64 bits.

## O que há de novo

**Vários órgãos no mesmo servidor**

- **Bancos isolados.** Cada um tem a sua pasta, o seu histórico, a sua chave de assinatura e as suas chaves
  de cifra. Criam-se, saem do ar e voltam com o servidor ligado. A base que já existia é o banco `principal`.
- **Usuários sem reinício.** Criar, bloquear, remover e trocar o token vale no pedido seguinte, e fecha as
  leituras ao vivo que o bloqueado tenha abertas. Quem fez cada coisa fica no histórico.
- **Prazo de guarda.** Uma regra por tipo ou por atributo retira o conteúdo antigo do disco. As provas
  continuam conferindo, inclusive as já entregues, e o vigia dá alarme se um conteúdo sair sem ordem.

**Arquivos grandes**

- Um arquivo vai em partes de até 8 MiB, em qualquer ordem, e continua de onde parou. O servidor confere o
  SHA-256 do conjunto e grava um registro só. O download aceita trechos.

**Integração**

- **Clientes para Java, .NET, Node e Go**, sem dependências de terceiros. O de Python passa a escolher o banco
  e a enviar arquivos.
- **HTTP completo:** seguir o histórico ao vivo (`GET /v1/events`), administrar (`POST /v1/admin`) e arquivos
  (`/v1/files`). Todas as recusas têm a mesma forma, `{"error", "message"}`.
- **A API numa página,** em `/docs`, com exemplos para experimentar no navegador, e em OpenAPI 3.1, em
  `/openapi.json`.

**Operação**

- **Painel do Grafana e alertas** prontos em `deploy/monitoramento`, com medidas novas de pedidos, tempos de
  resposta, bancos, disco e réplicas.
- **Log em JSON,** com `log_format = "json"`.
- A árvore de provas estragada por uma falha de disco refaz-se sozinha a partir do histórico, se os registros
  estiverem certos.

**Como se testa**

- **Simulador de falhas.** O log e o cluster inteiros correm em um processo só, com disco, rede e relógio
  falsos: quedas de energia, gravações pela metade, mensagens perdidas ou trocadas, relógios que saltam.
  Um defeito repete-se igual com a mesma semente. Corre na CI a cada mudança, e à noite com sementes novas.

## O que foi corrigido

O simulador achou 24 defeitos raros. A maior parte já saiu corrigida na 4.0.0, que se fez ao mesmo tempo. Só
nesta versão: em cluster, um registro grande podia não chegar a um nó por uma rede lenta, porque o envio era
cortado a meio e recomeçava sem fim.

Nos índices em disco da 4.1.0, que só existem em bases com muitos atributos diferentes:

- Uma queda logo depois de um arquivo do índice ser fechado podia deixar registros fora das buscas por
  atributo, e uma chave de idempotência repetida ser aceita. O arranque agora refaz o que o último checkpoint
  não cobre.
- Um arquivo do índice que falta ou que já não se lê deixa de contar como "não há". O servidor recusa a
  resposta e refaz o índice no arranque seguinte.
- O prazo de guarda retira os valores também desses arquivos.

## O que muda ao atualizar

- As recusas do HTTP em `/v1` têm sempre `error` com um código fixo e `message` com o texto. Um programa que
  lia o texto em `error` deve passar a ler `message`.
- Em `127.0.0.1`, o HTTP só atende pedidos feitos à própria máquina, desde a 4.1.0. Por trás de um proxy que
  repasse o `Host` original, ponha o endereço do site em `rest_cors_origins`.
- As medidas de `/metrics` levam `database="..."` quando a credencial vê vários bancos.
- Em cluster, atualize todos os nós antes de criar bancos, usuários ou regras de prazo.
- Para criar bancos e usuários numa instalação que vem da 4, a credencial de administração precisa de
  `"databases": ["*"]` em `credentials.json`. As instalações novas já a trazem.
- Dá para voltar para a 4 sem converter a base, enquanto não houver bancos novos, usuários criados em execução,
  arquivos em partes nem prazos de guarda: a 4 não conhece nada disso. Faça uma
  [cópia](../runbooks/backup.md) antes de atualizar.
- As provas da 5 conferem no `heraclitus-verify` da 4, menos as de registros cujo conteúdo já saiu.

## O que não foi testado

- Kubernetes: o chart é validado e desenhado, mas não foi instalado em um cluster.
- O painel do Grafana foi conferido consulta a consulta, com o interpretador do Prometheus, e não aberto em um
  Grafana. As páginas `/painel` e `/docs` foram testadas por programa, e não em navegadores diferentes.
- `production_mode`, com HSM e autoridade de carimbo reais, segue com [pendências](../BLOQUEIOS-PRODUCAO.md).
