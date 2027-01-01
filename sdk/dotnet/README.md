# HeraclitusDB.Client para .NET

Cliente do **HeraclitusDB** por HTTP. Precisa do .NET 8 ou mais novo e não traz pacotes de terceiros.

```bash
dotnet add reference sdk/dotnet/src/HeraclitusDB.Client.csproj
```

```csharp
using HeraclitusDB;

var db = new HeraclitusClient("http://127.0.0.1:7475", new()
{
    Token = Environment.GetEnvironmentVariable("HERACLITUS_TOKEN"),
});

var r = await db.AppendAsync(new("protocolo")
{
    Kind = "Oficio",
    Content = "texto da primeira versão",
    Attrs = new Dictionary<string, string> { ["doc_id"] = "of-12" },
    ValidFrom = new(2026, 3, 1, 0, 0, 0, TimeSpan.FromHours(-3)),
    Expect = new("of-12"), // só se ainda não existir
    IdempotencyKey = "of-12-v1",
    Receipt = true,
});

var linhas = await db.QueryAsync("MATCH (n) WHERE n.doc_id = \"of-12\" RETURN n.lsn, n.content");
var versoes = await db.HistoryAsync("of-12", asOf: Point.Lsn(r.Lsn + 1));

await using var arquivo = File.OpenRead("laudo.pdf");
var f = await db.PutFileAsync(arquivo, new(new("protocolo")) { Name = "laudo.pdf", MediaType = "application/pdf" });
await db.DownloadFileAsync(f.Lsn, "copia.pdf"); // confere o SHA-256

await foreach (var e in db.SubscribeAsync(r.Lsn)) Console.WriteLine($"{e.Lsn} {e.Kind}");
```

As recusas do servidor são `HeraclitusException`.

## Bom saber

- **Repetir sem duplicar:** com `IdempotencyKey`, o cliente repete sozinho quando a rede falha, e o servidor
  não grava duas vezes. Sem ela, uma falha volta como erro, porque não se sabe se gravou.
- **Condição:** `Expect` grava só se ninguém mexeu no documento entretanto. Se mexeu, o erro diz
  `ConditionFailed`.
- **Arquivos grandes:** vão em partes de 4 MiB. Com o mesmo `UploadId`, um envio interrompido continua
  de onde parou.
- **Bancos:** `WithDatabase("saude")` escolhe o banco de um órgão no mesmo servidor.
- **TLS:** o cliente fala com o endereço HTTP do servidor. Fora da própria máquina, ponha o servidor
  atrás de TLS: o token vai em cada pedido.
- **Comprovantes:** guarde o `receipt` como veio. O `heraclitus-verify` confere-o sem o banco.

O roteiro de `sdk/conformidade.py` corre igual em todos os clientes, contra um servidor de verdade.

## Licença

[Apache 2.0](LICENSE). Copyright 2026 Jose R F Junior. Pode entrar num programa seu, de código aberto ou
fechado. Vale para este cliente; o servidor do HeraclitusDB continua sob a GPL 2.0.
