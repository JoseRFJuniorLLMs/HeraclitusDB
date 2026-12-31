# Operações

## Objetivo operacional

Operar o HeraclitusDB significa preservar três coisas ao mesmo tempo: **disponibilidade, integridade e capacidade de explicar o que aconteceu**. Em ambientes públicos, recuperar o serviço sem recuperar a trilha de evidência pode ser insuficiente.

## Rotina diária

A equipe de operação deve acompanhar:

- disponibilidade das superfícies de serviço;
- saúde de storage e espaço livre;
- latência e throughput de ingestão;
- backlog de views/índices;
- erros de verificação de integridade;
- estado de replicação quando habilitada;
- falhas de autenticação/autorização;
- alertas do Sentinel;
- sucesso de backup e cópia externa;
- versão, commit e configuração efetivamente carregados.

## Os comandos do dia

```bash
curl -fsS http://127.0.0.1:7475/healthz        # está no ar
heraclitus top                                 # tela ao vivo
heraclitus storage doctor /var/lib/heraclitusdb
heraclitus backup create /var/lib/heraclitusdb --to /copias/dados --incremental
heraclitus backup verify /copias/dados/<cópia>
```

O `/metrics` serve o Prometheus. Três valores merecem alerta:

| métrica | alerta |
|---|---|
| `heraclitus_scrub_failures` | acima de zero: o disco devolveu um byte diferente do que foi gravado. `heraclitus_scrub_repairs_total` diz quantos segmentos o vigia [refez](../md/REPARO.md) |
| `heraclitus_scrub_last_pass_timestamp_seconds` | parado há mais de dois intervalos: o vigia não termina a volta |
| `heraclitus_requests_limited_total` | a crescer: algum cliente passa do limite |

E um [auditor](../../README.md#vigiar-de-fora) em outra máquina, porque nenhuma métrica do
próprio servidor prova que o histórico não foi refeito.

## Observabilidade

A integração institucional deve produzir métricas, logs e traces suficientes para reconstruir incidentes sem exigir acesso irrestrito ao conteúdo sensível.

Separar:

1. **telemetria de infraestrutura**: CPU, memória, disco, rede, file descriptors;
2. **telemetria de serviço**: requests, latência, erros, filas, timeouts;
3. **telemetria de dados**: LSN, segmentos, checkpoints, lag e verificações;
4. **telemetria de segurança**: autenticação, políticas, incidentes e ações;
5. **telemetria de release**: versão, hash, commit, feature set e configuração.

## Backup e restauração

Os passos estão em [backup](../runbooks/backup.md) e [restore](../runbooks/restore.md). A cópia se faz com o
banco ligado; os dados e as chaves vão para lugares diferentes.

Backup só é confiável depois de restauração testada. O procedimento deve registrar:

- escopo dos dados e metadados;
- consistência do ponto de recuperação;
- chaves necessárias;
- checksums/hashes;
- local e domínio de falha da cópia;
- tempo de restauração medido;
- resultado da verificação após restore.

Uma restauração deve terminar com validação funcional **e** validação de integridade.

## Continuidade e DR

Defina RPO e RTO por serviço consumidor. Para cada cenário crítico, mantenha runbook executável:

| Cenário | Resposta esperada |
|---|---|
| processo encerrado abruptamente | reinício + recovery + verificação |
| perda de nó | failover conforme topologia |
| corrupção de segmento | detecção, isolamento e recuperação |
| perda de storage | restore a partir de cópia validada |
| release defeituoso | rollback com preservação do log |
| chave indisponível | procedimento de contingência controlado |
| comprometimento | contenção, coleta de evidência, rotação e recuperação |

## Atualização

Toda atualização deve possuir:

1. release identificado;
2. changelog técnico;
3. avaliação de migração de formato;
4. backup prévio validado;
5. teste em ambiente representativo;
6. janela e responsável;
7. critério de abortar;
8. procedimento de rollback;
9. verificação pós-upgrade.

## Runbooks

O repositório mantém runbooks em [`../runbooks/`](../runbooks/). Eles devem ser considerados documentação operacional viva e versionados junto do código que alteram.

## Incidentes

Durante um incidente:

- preserve logs e artefatos antes de ações destrutivas;
- registre horário, operador, comando/ação e motivo;
- evite “corrigir” apagando a evidência;
- capture hashes dos artefatos relevantes;
- diferencie recuperação do serviço de encerramento da causa raiz;
- após estabilização, produza análise técnica e ações preventivas.

## Critério de produção

Consulte também [`../BLOQUEIOS-PRODUCAO.md`](../BLOQUEIOS-PRODUCAO.md) e [`../qualification/`](../qualification/). Um ambiente não deve ser classificado como “produção pronta” apenas porque iniciou sem erro e respondeu a uma query feliz. Computadores são muito cooperativos até o primeiro disco morrer às 3h17.
