# Pacotes Linux

| ficheiro | para que serve |
|---|---|
| `instalar.sh` | instala, atualiza e remove, como serviço ou numa pasta |
| `heraclitus.toml` | a configuração que o instalador e os pacotes põem em `/etc/heraclitusdb` |
| `systemd/heraclitusdb.service` | o serviço |
| `montar-pacote.sh` | monta o `.tar.gz` de uma release a partir dos programas compilados |
| `build-linux-packages.sh` | faz o `.deb` e o `.rpm` a partir do mesmo conteúdo |
| `test_instalar.sh` | instala um pacote de verdade e confere o que ficou |

O `.deb` e o `.rpm` criam as credenciais em `/etc/heraclitusdb/credentials` e deixam o
serviço parado. Depois de rever a configuração:

```bash
sudo systemctl enable --now heraclitusdb
```

Atualizar o pacote reinicia o serviço, se estiver ligado, e não toca na configuração
alterada, nas credenciais nem nos dados. Desinstalar também não.

Os pacotes `heraclitusdb` e `heraclitusdb-completa` são as duas edições; só se instala
uma. Os programas são compilados em Debian 11, e correm em Debian 11, Ubuntu 20.04,
RHEL 9 ou mais recentes.
