# Monitoramento

O servidor conta o que se passa de três maneiras: medidas para o Prometheus, um painel
pronto para o Grafana e um log que uma máquina consegue ler.

## Medidas

`GET /metrics`, na porta do HTTP, no formato do Prometheus. Pede o papel `auditor`. Uma
credencial só dos bancos A e B vê esses dois; com `databases: ["*"]` vê todos, e cada
linha diz o banco em `database`.

| O quê | Medidas |
|---|---|
| Pedidos | `heraclitus_requests_total{port,operation,result}`, `heraclitus_request_duration_seconds` |
| Bancos | `heraclitus_events`, memória dos índices, modo degradado |
| Integridade | a última conferência e os registros que não conferem |
| Disco | `heraclitus_disk_free_bytes`, `heraclitus_disk_size_bytes` |
| Réplicas | `heraclitus_raft_leader`, `heraclitus_raft_has_leader`, `heraclitus_raft_follower_lag` |

O Prometheus precisa de uma credencial. Em `deploy/monitoramento/prometheus.yml` está o
exemplo, que lê o token de um arquivo:

```yaml
scrape_configs:
  - job_name: heraclitusdb
    authorization:
      credentials_file: /etc/prometheus/heraclitusdb.token
    static_configs:
      - targets: ["127.0.0.1:7475"]
```

## Painel do Grafana

1. No Grafana, **Dashboards**, **New**, **Import**.
2. Escolha `deploy/monitoramento/grafana-heraclitusdb.json`.
3. Diga qual é a fonte do Prometheus.

A primeira linha responde a uma pergunta só: está tudo bem? As outras mostram os
pedidos, os bancos e, com vários servidores, quem lidera e quem está atrasado.

## Alertas

`deploy/monitoramento/alertas.yml` vai para o `rule_files` do Prometheus. Avisa quando:

- o servidor não responde;
- um registro não confere, ou um banco está em modo degradado;
- resta menos de 10% do disco;
- os pedidos estão a falhar;
- um banco não é conferido há mais de uma semana;
- um banco está sem líder, ou uma réplica ficou para trás.

## Log em JSON

```toml
log_format = "json"      # ou HERACLITUS_LOG_FORMAT=json
```

Um objeto por linha, para o Loki, o Elasticsearch e afins. O padrão, `"text"`, é para
ler no terminal. Nem um nem outro traz o conteúdo dos registros ou os tokens.

## A API numa página

`http://<rest_addr>/docs` mostra todas as operações do HTTP e deixa experimentá-las no
navegador. `http://<rest_addr>/openapi.json` é a mesma descrição em OpenAPI 3.1, para
gerar clientes ou importar no Postman. As duas abrem sem credencial, porque não têm
dados; as chamadas de teste levam o token que se escrever na página, que não fica
guardado.
