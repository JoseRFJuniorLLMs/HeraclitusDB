// SPDX-License-Identifier: Apache-2.0
// O roteiro comum aos clientes, contra um servidor de verdade: ver sdk/conformidade.py.
// Um programa em vez de um projecto de testes, para não precisar de nenhum pacote.
using System.Security.Cryptography;
using System.Text;
using HeraclitusDB;

var url = Environment.GetEnvironmentVariable("HERACLITUS_URL") ?? throw new("falta HERACLITUS_URL");
var db = new HeraclitusClient(url, new() { Token = Environment.GetEnvironmentVariable("HERACLITUS_TOKEN") });
var x = Guid.NewGuid().ToString("N")[..8];

static void Certo(bool c, object? oque = null)
{
    if (!c) throw new($"falhou: {oque}");
}
static async Task Recusa(string codigo, Func<Task> f)
{
    try
    {
        await f();
    }
    catch (HeraclitusException e)
    {
        Certo(e.Code == codigo, $"queria {codigo}, veio {e.Code}: {e.Message}");
        return;
    }
    throw new($"não recusou com {codigo}");
}

// Sem chave de idempotência, acima do limite de pedidos: nada se perde nem se repete.
{
    var rajada = new Dictionary<string, string> { ["rajada"] = x };
    await Task.WhenAll(Enumerable.Range(0, 300).Select(i =>
        db.AppendAsync(new("a") { Content = $"n{i}", Attrs = rajada })));
    var gravados = (await db.QueryAsync($"MATCH (n) WHERE n.rajada = \"{x}\" RETURN n LIMIT 1000"))
        .EnumerateArray().Select(n => n.GetProperty("content").GetString()).ToList();
    Certo(gravados.Count == 300 && gravados.Distinct().Count() == 300, $"{gravados.Count} gravados");
}

{
    var doc = $"of-{x}";
    var attrs = new Dictionary<string, string> { ["doc_id"] = doc };
    var v1 = new Event("protocolo")
    {
        Kind = "Oficio",
        Content = "primeira versão",
        Attrs = attrs,
        ValidFrom = new(2026, 3, 1, 0, 0, 0, TimeSpan.Zero),
        IdempotencyKey = $"{doc}-v1",
        Expect = new(doc),
        Receipt = true,
    };
    var r = await db.AppendAsync(v1);
    Certo(!r.Deduplicated && r.EventId.Length == 26 && r.Receipt is not null, r);
    var outra = await db.AppendAsync(v1);
    Certo(outra.Deduplicated && outra.Lsn == r.Lsn, outra);
    await Recusa("idempotency_conflict", () => db.AppendAsync(v1 with { Content = "outro" }));
    await Recusa("condition_failed", () => db.AppendAsync(new("a") { Attrs = attrs, Expect = new(doc) }));

    var lote = await db.AppendBatchAsync(
        [
            new("protocolo")
            {
                Kind = "Oficio", Content = "segunda versão", Attrs = attrs,
                ValidFrom = new(2026, 3, 10, 0, 0, 0, TimeSpan.Zero), Expect = new(doc, r.Lsn),
            },
            new("protocolo") { Kind = "Despacho", ContentBytes = [0, 255], Parents = [r.EventId] },
        ],
        atomic: true, receipt: true);
    Certo(lote.Results[1].Lsn == lote.Results[0].Lsn + 1 && lote.Receipt is not null, lote);

    Certo((await db.HistoryAsync(doc)).ToString().Contains("segunda"));
    Certo(!(await db.HistoryAsync(doc, asOf: Point.Lsn(r.Lsn + 1))).ToString().Contains("segunda"));
    var emMarco = await db.HistoryAsync(doc, validAt: new(2026, 3, 5, 0, 0, 0, TimeSpan.Zero));
    Certo(emMarco.ToString().Contains("primeira"));
    Certo((await db.WhyAsync(lote.Results[1].EventId)).ToString().Contains(r.EventId));
    try
    {
        await db.HistoryAsync("a\"b");
        Certo(false, "aceitou aspas");
    }
    catch (ArgumentException) { }
    var q = $"MATCH (n) WHERE n.doc_id = \"{doc}\" RETURN n.lsn";
    Certo((await db.QueryAsync(q)).GetArrayLength() == 2);
    Certo((await db.QueryAsync(q, Point.Lsn(r.Lsn + 1))).GetArrayLength() == 1);
    Certo((await db.QueryAsync(q, Point.Time(DateTimeOffset.Now.AddYears(-1)))).GetArrayLength() == 0);
    await Recusa("invalid_argument", () => db.QueryAsync("ISTO NÃO É NADA"));
    await db.ProveAsync([r.Lsn, lote.Results[0].Lsn]);
    await db.SignedStateAsync(1);

    var vistos = new List<StoredEvent>();
    await foreach (var e in db.SubscribeAsync(r.Lsn))
    {
        vistos.Add(e);
        if (vistos.Count == 3) break;
    }
    Certo(vistos[0].Content == "primeira versão" && vistos[2].Lsn == r.Lsn + 2, vistos[0]);
    Certo(vistos[2].ContentBytes() is [0, 255], vistos[2]);
    Certo(DateTimeOffset.UtcNow - vistos[2].RecordedAt < TimeSpan.FromMinutes(5), vistos[2]);
    Console.WriteLine("gravar, repetir e condições: ok");
}
{
    var dados = Encoding.UTF8.GetBytes(string.Concat(Enumerable.Repeat("HeraclitusDB ", (9 << 20) / 13)));
    var f = new FileUpload(new("protocolo")) { UploadId = $"net-{x}", Name = "laudo nº 1.pdf", MediaType = "application/pdf" };
    // Um envio que se interrompe depois da primeira parte.
    try
    {
        await db.PutFileAsync(new Interrompido(dados, 5 << 20), f);
        Certo(false, "não falhou");
    }
    catch (IOException) { }
    var r = await db.PutFileAsync(new MemoryStream(dados), f);
    await using (var troco = await db.ReadFileAsync(r.Lsn, (4 << 20) - 5, 10))
    {
        var lido = new MemoryStream();
        await troco.Body.CopyToAsync(lido);
        Certo(lido.ToArray().AsSpan().SequenceEqual(dados.AsSpan((4 << 20) - 5, 10)));
        Certo(troco.Size == dados.Length && troco.Sha256 == Convert.ToHexString(SHA256.HashData(dados)).ToLowerInvariant(), troco);
    }
    var pasta = Directory.CreateTempSubdirectory("heraclitus-");
    var caminho = Path.Combine(pasta.FullName, "laudo.pdf");
    var info = await db.DownloadFileAsync(r.Lsn, caminho);
    Certo(info.Name == f.Name && File.ReadAllBytes(caminho).AsSpan().SequenceEqual(dados), info);
    Certo(pasta.GetFiles().Length == 1);
    pasta.Delete(true);
    await Recusa("not_found", () => db.ReadFileAsync(999_999_999));
    Console.WriteLine("ficheiros em partes: ok");
}
{
    var banco = $"d{x}";
    await db.AdminAsync("database-create", banco);
    await Recusa("admin_failed", () => db.AdminAsync("database-create", "Nome Mau!"));
    var ana = await db.AdminAsync("user-create", new
    {
        principal = $"ana-{banco}",
        roles = new[] { "writer", "reader" },
        databases = new[] { banco },
    });
    var dela = new HeraclitusClient(url, new() { Token = ana.GetProperty("token").GetString(), Database = banco });
    Certo((await dela.AppendAsync(new("ana") { Content = "só aqui" })).Lsn == 0);
    await Recusa("permission_denied", () => dela.AdminAsync("users"));
    await Recusa("unauthenticated", () => dela.WithDatabase("principal").QueryAsync("MATCH (n) RETURN n"));
    await db.AdminAsync("user-block", $"ana-{banco}");
    await Recusa("unauthenticated", () => dela.AppendAsync(new("ana")));
    Console.WriteLine("bancos e utilizadores: ok");
}

sealed class Interrompido(byte[] dados, int ate) : MemoryStream(dados, 0, ate)
{
    public override async ValueTask<int> ReadAsync(Memory<byte> b, CancellationToken ct = default) =>
        await base.ReadAsync(b, ct) is > 0 and var n ? n : throw new IOException("a luz faltou");
}
