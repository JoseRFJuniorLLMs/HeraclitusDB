# Instalação

## 1. Instalar

Linux x86_64, como serviço:

```bash
curl -fsSL https://github.com/JoseRFJuniorLLMs/HeraclitusDB/releases/latest/download/instalar.sh | sudo sh    # ESCREVE
```

A versão 5 é testada e entregue só em Linux; não há pacote dela para Windows. O que segue
sobre Windows vale para a versão 4.

Windows, num PowerShell aberto como Administrador:

```powershell
irm https://github.com/JoseRFJuniorLLMs/HeraclitusDB/releases/latest/download/instalar.ps1 -OutFile "$env:TEMP\instalar.ps1"; powershell -ExecutionPolicy Bypass -File "$env:TEMP\instalar.ps1"    # ESCREVE
```

Os dois conferem a soma do pacote, criam uma conta sem privilégios, as credenciais
e a configuração, ligam a cifra e arrancam o serviço, a atender só a própria
máquina. Rodar outra vez atualiza.

| | Linux | Windows |
|---|---|---|
| programas | `/usr/local/bin` | `C:\Program Files\HeraclitusDB` |
| configuração | `/etc/heraclitusdb/heraclitus.toml` | `C:\ProgramData\HeraclitusDB\heraclitus.toml` |
| credenciais | `/etc/heraclitusdb/credentials` | `C:\ProgramData\HeraclitusDB\credentials` |
| dados | `/var/lib/heraclitusdb` | `C:\ProgramData\HeraclitusDB\data` |
| log do processo | `journalctl -u heraclitusdb` | `C:\ProgramData\HeraclitusDB\logs` |

Há também pacotes `.deb` e `.rpm`, a imagem de contentor (`deploy/compose.yaml`) e
o chart do Helm (`deploy/helm/heraclitus`).

### Conferir a proveniência antes de abrir

A soma diz que o ficheiro chegou inteiro. Que foi a CI do projeto que o fez, e a
partir de que commit, diz a atestação:

```bash
gh attestation verify heraclitus-<versão>-linux-x86_64.tar.gz --repo JoseRFJuniorLLMs/HeraclitusDB
```

Sem rede: leve o pacote e o `.sha256`, e use `--arquivo` (ou `-Arquivo`). Ver
[air-gap-update.md](air-gap-update.md).

## 2. Guardar as chaves e os tokens

```bash
heraclitus backup keys /var/lib/heraclitusdb --to <fora desta máquina>    # ESCREVE
```

Sem as chaves, o conteúdo cifrado não se lê. Passe o `admin.token` para um cofre e
apague-o do servidor; as aplicações usam o `writer.token`, ou melhor, uma credencial
para cada uma em `credentials.json`, que o servidor relê sozinho.

## 3. Atender outras máquinas

Em `heraclitus.toml`:

```toml
grpc_addr = "0.0.0.0:7474"
tls_cert_path = "/etc/heraclitusdb/tls/server.crt"
tls_key_path = "/etc/heraclitusdb/tls/server.key"
tls_client_ca_path = "/etc/heraclitusdb/tls/clientes.crt"   # opcional: mTLS
```

Fora de `127.0.0.1` o servidor não arranca sem TLS e sem credenciais. O HTTP não tem
TLS: deixe-o em `127.0.0.1`, com um proxy com TLS à frente se precisar dele.

## 4. Apertar para produção

```toml
production_mode = true
encryption_at_rest = true
audit_queries = true
telemetry_interval_secs = 0
fsync = { mode = "always" }
signing_dir = "/outro-disco/signing"
```

`production_mode` recusa arrancar sem cifra, credenciais, auditoria e carimbo do tempo
verificável; as mensagens dizem o que falta.

```bash
heraclitus-qualifier doctor --config /etc/heraclitusdb/heraclitus.toml
```

Siga só com `blocking=0`.

## 5. Provar que está instalado

```bash
curl -fsS http://127.0.0.1:7475/healthz
T=$(sudo cat /etc/heraclitusdb/credentials/writer.token)
curl -fsS -H "Authorization: Bearer $T" -H 'Content-Type: application/json' \
  -d '{"agent_id":"instalacao","kind":"Teste","content":"gravei","receipt":true}' \
  http://127.0.0.1:7475/v1/events                                   # ESCREVE
curl -fsS -H "Authorization: Bearer $T" -H 'Content-Type: application/json' \
  -d '{"gql":"MATCH (n) RETURN n ORDER BY n.lsn DESC LIMIT 1"}' http://127.0.0.1:7475/v1/query
```

## 6. Antes de dizer que está em produção

- [ ] cópia dos dados e das chaves agendadas, e **um restore já testado**
      ([restore.md](restore.md));
- [ ] `heraclitus-auditor watch` a correr noutra máquina;
- [ ] um alerta para `heraclitus_scrub_failures` acima de zero;
- [ ] troca dos certificados marcada ([certificate-rotation.md](certificate-rotation.md));
- [ ] `doctor` sem achados que impeçam;
- [ ] relógio do servidor sincronizado.
