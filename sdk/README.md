# Clientes do HeraclitusDB

| Linguagem | Pasta | Fala por | Precisa de |
|---|---|---|---|
| Java | [`java`](java) | HTTP | Java 11, nenhuma biblioteca |
| .NET | [`dotnet`](dotnet) | HTTP | .NET 8, nenhum pacote |
| Node | [`node`](node) | HTTP | Node 22, nenhum pacote |
| Go | [`go`](go) | HTTP | Go 1.21, só a biblioteca padrão |
| Python | [`python`](python) | gRPC | Python 3.9, `grpcio` e `protobuf` |
| Rust | [`../crates/heraclitus-client`](../crates/heraclitus-client) | gRPC | |
| Python, sem servidor | [`python-embedded`](python-embedded) | no mesmo processo | |

Todos gravam, consultam, provam, seguem o log, administram e enviam arquivos em partes. Para outra
linguagem, a API HTTP basta: o próprio servidor a mostra em `/docs`.

`python3 sdk/conformidade.py` sobe um servidor de verdade e corre nele o mesmo roteiro com cada cliente:
repetição sem duplicar, condições, lote de tudo ou nada, viagem no tempo, provas, subscrição, um envio de
arquivo interrompido e retomado, bancos isolados e utilizadores bloqueados.
