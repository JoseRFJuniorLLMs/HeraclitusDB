// SPDX-License-Identifier: Apache-2.0
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace HeraclitusDB;

/// <summary>Uma recusa do servidor. <c>Status</c> é 0 se ele nem respondeu.</summary>
public sealed class HeraclitusException(int status, string code, string message, Exception? inner = null)
    : Exception(message, inner)
{
    public int Status { get; } = status;
    public string Code { get; } = code;

    /// <summary>A condição de <see cref="Event.Expect"/> já não era verdade: nada foi gravado.</summary>
    public bool ConditionFailed => Code == "condition_failed";

    /// <summary>Vale a pena tentar outra vez.</summary>
    public bool Retryable => Status is 0 or 429 or 503;

    /// <summary>Passou do limite de pedidos. O servidor recusou-o sem o correr: nada foi gravado.</summary>
    public bool RateLimited => Code == "too_many_requests";

    /// <summary>Quanto o servidor manda esperar, se o disse.</summary>
    public TimeSpan RetryAfter { get; init; }
}

/// <summary>
/// "O último registo cujo atributo <c>Attr</c> vale <c>Value</c> ainda é o <c>LastLsn</c>."
/// Sem <c>LastLsn</c>, "ainda não existe nenhum".
/// </summary>
public sealed record Expect(string Value, ulong? LastLsn = null, string Attr = "doc_id");

/// <summary>Um evento a gravar.</summary>
/// <param name="AgentId">A pessoa, o sistema ou o titular a quem o registo pertence.</param>
public sealed record Event(string AgentId)
{
    public string? SessionId { get; init; }
    public string? Kind { get; init; }

    /// <summary>O conteúdo em texto. Para bytes, use <see cref="ContentBytes"/>.</summary>
    public string? Content { get; init; }
    public byte[]? ContentBytes { get; init; }
    public IReadOnlyDictionary<string, string>? Attrs { get; init; }

    /// <summary>Os identificadores dos eventos de onde este veio.</summary>
    public IReadOnlyList<string>? Parents { get; init; }

    /// <summary>Com ela, repetir o mesmo evento não o duplica.</summary>
    public string? IdempotencyKey { get; init; }
    public DateTimeOffset? ValidFrom { get; init; }
    public DateTimeOffset? ValidTo { get; init; }
    public Expect? Expect { get; init; }

    /// <summary>Pede o comprovante assinado na resposta.</summary>
    public bool Receipt { get; init; }

    internal Dictionary<string, object?> Corpo()
    {
        var j = new Dictionary<string, object?> { ["agent_id"] = AgentId };
        void Por(string nome, object? v)
        {
            if (v is not null) j[nome] = v;
        }
        Por("session_id", SessionId);
        Por("kind", Kind);
        Por("content", Content);
        Por("content_base64", ContentBytes is { } b ? Convert.ToBase64String(b) : null);
        Por("attrs", Attrs);
        Por("parents", Parents);
        Por("idempotency_key", IdempotencyKey);
        Por("valid_from", ValidFrom is { } de ? HeraclitusClient.Instante(de) : null);
        Por("valid_to", ValidTo is { } ate ? HeraclitusClient.Instante(ate) : null);
        if (Expect is { } e) j["expect"] = new { attr = e.Attr, value = e.Value, last_lsn = e.LastLsn };
        if (Receipt) j["receipt"] = true;
        return j;
    }
}

/// <summary>O que ficou gravado. <c>Receipt</c> é o JSON que o <c>heraclitus-verify</c> confere.</summary>
public sealed record Appended(
    [property: JsonPropertyName("lsn")] ulong Lsn,
    [property: JsonPropertyName("event_id")] string EventId,
    [property: JsonPropertyName("deduplicated")] bool Deduplicated,
    [property: JsonPropertyName("receipt")] JsonElement? Receipt);

public sealed record AppendedBatch(
    [property: JsonPropertyName("results")] IReadOnlyList<Appended> Results,
    [property: JsonPropertyName("receipt")] JsonElement? Receipt);

/// <summary>Um evento lido do log.</summary>
public sealed record StoredEvent
{
    [JsonPropertyName("lsn")] public required ulong Lsn { get; init; }
    [JsonPropertyName("id")] public required string EventId { get; init; }
    [JsonPropertyName("agent_id")] public required string AgentId { get; init; }
    [JsonPropertyName("session_id")] public string SessionId { get; init; } = "";
    [JsonPropertyName("kind")] public required string Kind { get; init; }

    /// <summary>Texto, ou <c>hex:...</c> se não for UTF-8: ver <see cref="ContentBytes"/>.</summary>
    [JsonPropertyName("content")] public string Content { get; init; } = "";
    [JsonPropertyName("attrs")] public IReadOnlyDictionary<string, string> Attrs { get; init; } = new Dictionary<string, string>();
    [JsonPropertyName("parents")] public IReadOnlyList<string> Parents { get; init; } = [];
    [JsonPropertyName("recorded_at")] public DateTimeOffset RecordedAt { get; init; }

    public byte[] ContentBytes() =>
        Content.StartsWith("hex:", StringComparison.Ordinal)
            ? Convert.FromHexString(Content.AsSpan(4))
            : Encoding.UTF8.GetBytes(Content);
}

/// <summary>Um ponto no tempo do banco.</summary>
public readonly record struct Point
{
    internal string? Gql { get; private init; }

    /// <summary>O banco quando tinha <paramref name="n"/> registos.</summary>
    public static Point Lsn(ulong n) => new() { Gql = $"LSN {n}" };

    /// <summary>O que se sabia naquele instante.</summary>
    public static Point Time(DateTimeOffset t) => new() { Gql = $"TIMESTAMP \"{HeraclitusClient.Instante(t)}\"" };
}

/// <summary>Os dados de um ficheiro a enviar.</summary>
/// <param name="Record">O registo, sem conteúdo nem <c>IdempotencyKey</c>: identifica-o o <c>UploadId</c>.</param>
public sealed record FileUpload(Event Record)
{
    /// <summary>Com o mesmo, um envio interrompido continua onde ia.</summary>
    public string UploadId { get; init; } = Guid.NewGuid().ToString("N");
    public string Name { get; init; } = "";
    public string MediaType { get; init; } = "";
}

/// <summary>O ficheiro de um registo. Larga-se no fim da leitura.</summary>
public sealed record StoredFile(string Name, string MediaType, long Size, string Sha256, Stream Body) : IAsyncDisposable
{
    public ValueTask DisposeAsync() => Body.DisposeAsync();
}

public sealed record HeraclitusOptions
{
    public string? Token { get; init; }
    public string? Database { get; init; }

    /// <summary>O prazo de cada pedido.</summary>
    public TimeSpan Timeout { get; init; } = TimeSpan.FromSeconds(30);

    /// <summary>Quantas vezes se repete o que é seguro repetir.</summary>
    public int Retries { get; init; } = 3;
}

/// <summary>Cliente do HeraclitusDB por HTTP. Pode ser usado por várias threads.</summary>
public sealed partial class HeraclitusClient
{
    /// <summary>O tamanho de cada parte de um ficheiro.</summary>
    public const int PartSize = 4 << 20;

    private static readonly HttpClient Comum = new(new SocketsHttpHandler
    {
        PooledConnectionLifetime = TimeSpan.FromMinutes(5),
    })
    { Timeout = System.Threading.Timeout.InfiniteTimeSpan };

    private readonly string _url;
    private readonly HeraclitusOptions _o;
    private readonly HttpClient _http;

    /// <param name="url">O endereço HTTP do servidor, como http://127.0.0.1:7475.</param>
    /// <param name="options">Credencial, banco e prazos.</param>
    /// <param name="http">Para TLS com certificado próprio, proxy, etc. O prazo dele tem de ser infinito.</param>
    public HeraclitusClient(string url, HeraclitusOptions? options = null, HttpClient? http = null)
    {
        _url = url.TrimEnd('/');
        _o = options ?? new();
        _http = http ?? Comum;
    }

    /// <summary>O mesmo servidor e a mesma credencial, noutro banco.</summary>
    public HeraclitusClient WithDatabase(string database) => new(_url, _o with { Database = database }, _http);

    internal static string Instante(DateTimeOffset t) => t.ToString("yyyy-MM-dd'T'HH:mm:ss.fffK", CultureInfo.InvariantCulture);

    private sealed record Pedido(HttpMethod Metodo, string Rota)
    {
        public Func<HttpContent>? Corpo { get; init; }
        public RangeHeaderValue? Intervalo { get; init; }
        public bool UmaVez { get; init; }
        public bool SemPrazo { get; init; }
        public TimeSpan Mais { get; init; }
    }

    private async Task<HttpResponseMessage> Tentar(Pedido p, CancellationToken ct)
    {
        using var prazo = CancellationTokenSource.CreateLinkedTokenSource(ct);
        if (!p.SemPrazo) prazo.CancelAfter(_o.Timeout + p.Mais);
        using var req = new HttpRequestMessage(p.Metodo, _url + p.Rota) { Content = p.Corpo?.Invoke() };
        req.Headers.Range = p.Intervalo;
        if (_o.Token is { } t) req.Headers.Authorization = new("Bearer", t);
        if (_o.Database is { } b) req.Headers.Add("X-Heraclitus-Database", b);
        HttpResponseMessage r;
        try
        {
            r = await _http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, prazo.Token).ConfigureAwait(false);
        }
        catch (Exception e) when (e is HttpRequestException || (e is OperationCanceledException && !ct.IsCancellationRequested))
        {
            throw new HeraclitusException(0, "unavailable", $"{p.Metodo} {p.Rota}: {e.Message}", e);
        }
        if (r.IsSuccessStatusCode) return r;
        using (r)
        {
            var texto = await r.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            var (codigo, mensagem) = ("internal", texto.Length > 0 ? texto : r.ReasonPhrase ?? "");
            var esperar = TimeSpan.Zero;
            try
            {
                var j = JsonSerializer.Deserialize<Dictionary<string, JsonElement>>(texto);
                codigo = j?.GetValueOrDefault("error").ToString() ?? codigo;
                if (j is not null && j.TryGetValue("message", out var m)) mensagem = m.ToString();
                if (j is not null && j.TryGetValue("retry_after_ms", out var ms) && ms.TryGetInt64(out var n))
                    esperar = TimeSpan.FromMilliseconds(n);
            }
            catch (Exception e) when (e is JsonException or InvalidOperationException) { }
            throw new HeraclitusException((int)r.StatusCode, codigo, mensagem) { RetryAfter = esperar };
        }
    }

    private static Task Dormir(int tentativa, CancellationToken ct) =>
        Task.Delay(TimeSpan.FromMilliseconds((200 << Math.Min(tentativa, 6)) * (1 + Random.Shared.NextDouble())), ct);

    private async Task<HttpResponseMessage> Pedir(Pedido p, CancellationToken ct)
    {
        var inicio = Stopwatch.StartNew();
        for (int i = 0, limitado = 0; ;)
        {
            TimeSpan? espera = null;
            try
            {
                return await Tentar(p, ct).ConfigureAwait(false);
            }
            // O que passou do limite não correu: repete-se sempre, até ao prazo.
            catch (HeraclitusException e) when (e.RateLimited && _o.Retries > 0)
            {
                var ms = Math.Max(e.RetryAfter.TotalMilliseconds, 50 << Math.Min(limitado++, 4));
                espera = TimeSpan.FromMilliseconds(ms * (1 + Random.Shared.NextDouble()));
                if (!p.SemPrazo && inicio.Elapsed + espera > _o.Timeout + p.Mais) throw;
            }
            catch (HeraclitusException e) when (!p.UmaVez && e.Retryable && i < _o.Retries) { }
            if (espera is { } t) await Task.Delay(t, ct).ConfigureAwait(false);
            else await Dormir(i++, ct).ConfigureAwait(false);
        }
    }

    private async Task<JsonElement> Ler(Pedido p, CancellationToken ct)
    {
        using var r = await Pedir(p, ct).ConfigureAwait(false);
        var texto = await r.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        try
        {
            return JsonSerializer.Deserialize<JsonElement>(texto);
        }
        catch (JsonException)
        {
            // O plano de um EXPLAIN é texto.
            return JsonSerializer.SerializeToElement(texto);
        }
    }

    private static Pedido Json(string rota, object corpo) =>
        new(HttpMethod.Post, rota) { Corpo = () => JsonContent.Create(corpo, corpo.GetType()) };

    private static T Como<T>(JsonElement j) => j.Deserialize<T>() ?? throw new JsonException("resposta vazia");

    /// <summary>
    /// Grava um evento. Só volta depois de ele estar no disco. Sem <c>IdempotencyKey</c> não se
    /// repete sozinho: não se sabe se a primeira tentativa gravou.
    /// </summary>
    public async Task<Appended> AppendAsync(Event e, CancellationToken ct = default) =>
        Como<Appended>(await Ler(Json("/v1/events", e.Corpo()) with { UmaVez = e.IdempotencyKey is null }, ct).ConfigureAwait(false));

    /// <summary>Grava vários eventos; com <paramref name="atomic"/>, todos ou nenhum.</summary>
    public async Task<AppendedBatch> AppendBatchAsync(
        IReadOnlyCollection<Event> events, bool atomic = false, bool receipt = false, CancellationToken ct = default)
    {
        var corpo = new { events = events.Select(e => e.Corpo()).ToArray(), atomic, receipt };
        var p = Json("/v1/events", corpo) with { UmaVez = events.Any(e => e.IdempotencyKey is null) };
        return Como<AppendedBatch>(await Ler(p, ct).ConfigureAwait(false));
    }

    private static string Literal(string s) =>
        s.Contains('"')
            ? throw new ArgumentException($"a linguagem de consulta não aceita aspas num valor: {s}")
            : $"\"{s}\"";

    [GeneratedRegex("\"[^\"]*\"")] private static partial Regex Aspas();
    [GeneratedRegex(@"\bAS\s+OF\b", RegexOptions.IgnoreCase)] private static partial Regex JaTem();
    [GeneratedRegex(@"\bRETURN\b", RegexOptions.IgnoreCase)] private static partial Regex Retorno();

    private static string ComAsOf(string gql, Point? p)
    {
        if (p?.Gql is not { } ponto) return gql;
        // Dentro de aspas é dado, não sintaxe.
        var fora = Aspas().Replace(gql, m => new string('_', m.Length));
        if (JaTem().IsMatch(fora)) return gql;
        var r = Retorno().Match(fora);
        return r.Success ? gql.Insert(r.Index, $" AS OF {ponto} ") : $"{gql.TrimEnd()} AS OF {ponto}";
    }

    /// <summary>As linhas de uma consulta, ou o texto de um <c>EXPLAIN</c>.</summary>
    public Task<JsonElement> QueryAsync(string gql, Point? asOf = null, CancellationToken ct = default) =>
        Ler(Json("/v1/query", new { gql = ComAsOf(gql, asOf) }), ct);

    /// <summary>Todas as versões de um documento, e a que está em vigor.</summary>
    /// <param name="docId">O documento.</param>
    /// <param name="attr">O atributo que o identifica; por omissão, <c>doc_id</c>.</param>
    /// <param name="validAt">Escolhe a versão que valia nesta data.</param>
    /// <param name="asOf">Conta só o que se sabia neste ponto.</param>
    /// <param name="proof">Junta a prova de cada versão.</param>
    /// <param name="ct">Cancela o pedido.</param>
    public Task<JsonElement> HistoryAsync(
        string docId, string? attr = null, DateTimeOffset? validAt = null, Point? asOf = null, bool proof = false,
        CancellationToken ct = default) =>
        QueryAsync(
            $"HISTORY({Literal(docId)}{(attr is null ? "" : ", " + Literal(attr))}){Quando(validAt, asOf)}"
                + (proof ? " WITH PROOF" : ""),
            null, ct);

    /// <summary>A cadeia de causas de um evento.</summary>
    public Task<JsonElement> WhyAsync(
        string eventId, DateTimeOffset? validAt = null, Point? asOf = null, CancellationToken ct = default) =>
        QueryAsync($"WHY({Literal(eventId)}){Quando(validAt, asOf)}", null, ct);

    private static string Quando(DateTimeOffset? validAt, Point? asOf) =>
        (validAt is { } v ? $" VALID AT \"{Instante(v)}\"" : "") + (asOf?.Gql is { } p ? $" AS OF {p}" : "");

    /// <summary>O pacote de evidência que o <c>heraclitus-verify</c> confere.</summary>
    public Task<JsonElement> ProveAsync(IEnumerable<ulong> lsns, CancellationToken ct = default) =>
        Ler(Json("/v1/prove", new { lsns }), ct);

    /// <summary>O estado assinado do log, e a prova de que continua o de <paramref name="knownSize"/> registos.</summary>
    public Task<JsonElement> SignedStateAsync(ulong knownSize = 0, CancellationToken ct = default) =>
        Ler(new(HttpMethod.Get, $"/v1/state?known_size={knownSize}"), ct);

    /// <summary>Uma operação de administração. <paramref name="arg"/> é texto, ou o que se queira em JSON.</summary>
    public async Task<JsonElement> AdminAsync(string op, object? arg = null, CancellationToken ct = default)
    {
        var r = await Ler(Json("/v1/admin", new { op, arg }) with { UmaVez = true }, ct).ConfigureAwait(false);
        var m = r.GetProperty("message");
        return r.GetProperty("ok").GetBoolean() ? m : throw new HeraclitusException(200, "admin_failed", m.ToString());
    }

    /// <summary>O log a partir de <paramref name="fromLsn"/> e, depois, o que for entrando. Religa sozinho.</summary>
    public async IAsyncEnumerable<StoredEvent> SubscribeAsync(
        ulong fromLsn = 0, [EnumeratorCancellation] CancellationToken ct = default)
    {
        for (var falhas = 0; ;)
        {
            HttpResponseMessage? r = null;
            StreamReader? de = null;
            try
            {
                while (true)
                {
                    string? linha;
                    try
                    {
                        if (de is null)
                        {
                            r = await Pedir(new(HttpMethod.Get, $"/v1/events?from_lsn={fromLsn}") { SemPrazo = true }, ct).ConfigureAwait(false);
                            de = new(await r.Content.ReadAsStreamAsync(ct).ConfigureAwait(false));
                        }
                        linha = await de.ReadLineAsync(ct).ConfigureAwait(false);
                    }
                    catch (Exception e) when (e is IOException or HttpRequestException && falhas++ < _o.Retries)
                    {
                        break;
                    }
                    if (linha is null) break;
                    if (linha.Length == 0) continue;
                    var j = JsonSerializer.Deserialize<JsonElement>(linha);
                    if (j.TryGetProperty("error", out var erro))
                    {
                        var e = new HeraclitusException(503, erro.ToString(), j.GetProperty("message").ToString());
                        if (e.Code != "unauthenticated" && falhas++ < _o.Retries) break;
                        throw e;
                    }
                    falhas = 0;
                    var evento = Como<StoredEvent>(j);
                    fromLsn = evento.Lsn + 1;
                    yield return evento;
                }
            }
            finally
            {
                de?.Dispose();
                r?.Dispose();
            }
            await Dormir(falhas, ct).ConfigureAwait(false);
        }
    }

    /// <summary>
    /// Envia um ficheiro de qualquer tamanho, em partes. Os outros só o vêem depois de o servidor
    /// conferir o SHA-256 do conjunto.
    /// </summary>
    public async Task<Appended> PutFileAsync(Stream source, FileUpload file, CancellationToken ct = default)
    {
        var envio = $"/v1/files/{Uri.EscapeDataString(file.UploadId)}";
        var gravadas = await Ler(new(HttpMethod.Get, $"{envio}/parts"), ct).ConfigureAwait(false);
        var ja = gravadas.GetProperty("parts").EnumerateArray().Select(n => n.GetInt32()).ToHashSet();
        var dono = Uri.EscapeDataString(file.Record.AgentId);
        using var resumo = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        var parte = new byte[PartSize];
        var (parts, size) = (0, 0L);
        while (await source.ReadAtLeastAsync(parte, PartSize, false, ct).ConfigureAwait(false) is > 0 and var n)
        {
            parts++;
            size += n;
            resumo.AppendData(parte, 0, n);
            if (ja.Contains(parts)) continue;
            var p = new Pedido(HttpMethod.Put, $"{envio}/parts/{parts}?agent_id={dono}")
            {
                Corpo = () => new ByteArrayContent(parte, 0, n),
            };
            (await Pedir(p, ct).ConfigureAwait(false)).Dispose();
        }
        var corpo = file.Record.Corpo();
        var sha256 = Convert.ToHexString(resumo.GetHashAndReset()).ToLowerInvariant();
        corpo["file"] = new { parts, size, sha256, name = file.Name, media_type = file.MediaType };
        // Concluir relê o ficheiro inteiro no servidor.
        var fim = Json(envio, corpo) with { Mais = TimeSpan.FromMinutes(size >> 30) };
        return Como<Appended>(await Ler(fim, ct).ConfigureAwait(false));
    }

    /// <summary>Abre o ficheiro do registo <paramref name="lsn"/>. Sem <paramref name="length"/>, até ao fim.</summary>
    public async Task<StoredFile> ReadFileAsync(ulong lsn, long offset = 0, long? length = null, CancellationToken ct = default)
    {
        var p = new Pedido(HttpMethod.Get, $"/v1/files/{lsn}/content")
        {
            SemPrazo = true,
            Intervalo = offset > 0 || length is not null ? new(offset, offset + length - 1) : null,
        };
        var r = await Pedir(p, ct).ConfigureAwait(false);
        var c = r.Content.Headers;
        return new(
            c.ContentDisposition?.FileNameStar ?? "",
            c.ContentType?.ToString() ?? "",
            c.ContentRange?.Length ?? c.ContentLength ?? 0,
            r.Headers.ETag?.Tag.Trim('"') ?? "",
            await r.Content.ReadAsStreamAsync(ct).ConfigureAwait(false));
    }

    /// <summary>Baixa o ficheiro para <paramref name="path"/>. Só fica lá se o SHA-256 bater com o do registo.</summary>
    public async Task<StoredFile> DownloadFileAsync(ulong lsn, string path, CancellationToken ct = default)
    {
        await using var f = await ReadFileAsync(lsn, ct: ct).ConfigureAwait(false);
        var provisorio = $"{path}.{Guid.NewGuid():N}.parte";
        try
        {
            using var resumo = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            await using (var para = new FileStream(provisorio, FileMode.CreateNew))
            {
                var b = new byte[1 << 17];
                while (await f.Body.ReadAsync(b, ct).ConfigureAwait(false) is > 0 and var n)
                {
                    resumo.AppendData(b, 0, n);
                    await para.WriteAsync(b.AsMemory(0, n), ct).ConfigureAwait(false);
                }
                para.Flush(true);
            }
            if (!Convert.ToHexString(resumo.GetHashAndReset()).Equals(f.Sha256, StringComparison.OrdinalIgnoreCase))
                throw new HeraclitusException(0, "corrupted", "o ficheiro não chegou inteiro");
            File.Move(provisorio, path, true);
        }
        catch
        {
            File.Delete(provisorio);
            throw;
        }
        return f;
    }
}
