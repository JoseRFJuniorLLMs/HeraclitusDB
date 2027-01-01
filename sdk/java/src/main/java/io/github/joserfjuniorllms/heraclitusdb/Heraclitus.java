// SPDX-License-Identifier: Apache-2.0
package io.github.joserfjuniorllms.heraclitusdb;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpRequest.BodyPublisher;
import java.net.http.HttpRequest.BodyPublishers;
import java.net.http.HttpResponse;
import java.net.http.HttpResponse.BodyHandlers;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ThreadLocalRandom;
import java.util.function.Predicate;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Cliente do HeraclitusDB por HTTP, sem dependências. Pode ser usado por várias threads.
 *
 * <pre>{@code
 * Heraclitus db = Heraclitus.connect("http://127.0.0.1:7475").token(token).build();
 * Appended r = db.append(new Event("protocolo").kind("Oficio").content("...").attr("doc_id", "of-12"));
 * }</pre>
 */
public final class Heraclitus {
    /** O tamanho de cada parte de um ficheiro. */
    public static final int PART_SIZE = 4 << 20;

    private final Builder o;

    private Heraclitus(Builder o) {
        this.o = o;
    }

    /** @param url o endereço HTTP do servidor, como {@code http://127.0.0.1:7475} */
    public static Builder connect(String url) {
        return new Builder(url);
    }

    /** As opções do cliente. */
    public static final class Builder {
        private final String url;
        private String token;
        private String database;
        private Duration timeout = Duration.ofSeconds(30);
        private int retries = 3;
        private HttpClient http;

        private Builder(String url) {
            this.url = url.replaceAll("/+$", "");
        }

        public Builder token(String token) {
            this.token = token;
            return this;
        }

        public Builder database(String nome) {
            this.database = nome;
            return this;
        }

        /** O prazo de cada pedido. */
        public Builder timeout(Duration prazo) {
            this.timeout = prazo;
            return this;
        }

        /** Quantas vezes se repete o que é seguro repetir. */
        public Builder retries(int n) {
            this.retries = n;
            return this;
        }

        /** Para TLS com certificado próprio, proxy, etc. */
        public Builder httpClient(HttpClient http) {
            this.http = http;
            return this;
        }

        public Heraclitus build() {
            Builder c = new Builder(url);
            c.token = token;
            c.database = database;
            c.timeout = timeout;
            c.retries = retries;
            c.http = http != null ? http : HttpClient.newBuilder().connectTimeout(timeout).build();
            return new Heraclitus(c);
        }
    }

    /** O mesmo servidor e a mesma credencial, noutro banco. */
    public Heraclitus withDatabase(String nome) {
        return new Builder(o.url).token(o.token).database(nome).timeout(o.timeout).retries(o.retries)
                .httpClient(o.http).build();
    }

    // ── pedidos ──

    private HttpRequest.Builder pedido(String metodo, String rota, BodyPublisher corpo) {
        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create(o.url + rota)).method(metodo, corpo);
        if (o.token != null) {
            b.header("Authorization", "Bearer " + o.token);
        }
        if (o.database != null) {
            b.header("X-Heraclitus-Database", o.database);
        }
        return b;
    }

    private HttpRequest.Builder json(String rota, Map<String, Object> corpo) {
        return pedido("POST", rota, BodyPublishers.ofString(Json.stringify(corpo)))
                .header("Content-Type", "application/json")
                .timeout(o.timeout);
    }

    private HttpRequest.Builder get(String rota) {
        return pedido("GET", rota, BodyPublishers.noBody());
    }

    private HttpResponse<InputStream> tentar(HttpRequest p) {
        HttpResponse<InputStream> r;
        try {
            r = o.http.send(p, BodyHandlers.ofInputStream());
            if (r.statusCode() < 300) {
                return r;
            }
            String texto;
            try (InputStream de = r.body()) {
                texto = new String(de.readAllBytes(), StandardCharsets.UTF_8);
            }
            String codigo = "internal";
            String mensagem = texto.isEmpty() ? "HTTP " + r.statusCode() : texto;
            long esperar = 0;
            try {
                Map<?, ?> e = (Map<?, ?>) Json.parse(texto);
                codigo = String.valueOf(e.get("error"));
                mensagem = String.valueOf(e.get("message"));
                if (e.get("retry_after_ms") instanceof Number) {
                    esperar = ((Number) e.get("retry_after_ms")).longValue();
                }
            } catch (IllegalArgumentException | ClassCastException e) {
                // Não veio do banco: fica o texto como está.
            }
            throw new HeraclitusException(r.statusCode(), codigo, mensagem, null, esperar);
        } catch (IOException e) {
            throw semResposta(p, e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new HeraclitusException(0, "cancelled", "interrompido", e);
        }
    }

    private static HeraclitusException semResposta(HttpRequest p, IOException e) {
        return new HeraclitusException(0, "unavailable", p.method() + " " + p.uri().getPath() + ": " + e, e);
    }

    private static void dormir(int tentativa) {
        esperar(acaso(200L << Math.min(tentativa, 6)));
    }

    /** Entre {@code ms} e o dobro, para os clientes não voltarem todos ao mesmo tempo. */
    private static long acaso(long ms) {
        return ms + ThreadLocalRandom.current().nextLong(ms);
    }

    private static void esperar(long ms) {
        try {
            Thread.sleep(ms);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new HeraclitusException(0, "cancelled", "interrompido", e);
        }
    }

    private HttpResponse<InputStream> pedir(HttpRequest p, boolean repetir) {
        long inicio = System.nanoTime();
        int limitado = 0;
        for (int i = 0; ; ) {
            try {
                return tentar(p);
            } catch (HeraclitusException e) {
                // O que passou do limite não correu: repete-se sempre, até ao prazo.
                if (e.rateLimited() && o.retries > 0) {
                    long ms = acaso(Math.max(e.retryAfterMillis(), 50L << Math.min(limitado++, 4)));
                    Duration passou = Duration.ofNanos(System.nanoTime() - inicio).plusMillis(ms);
                    if (p.timeout().isPresent() && passou.compareTo(p.timeout().get()) > 0) {
                        throw e;
                    }
                    esperar(ms);
                    continue;
                }
                if (!repetir || !e.retryable() || e.code().equals("cancelled") || i >= o.retries) {
                    throw e;
                }
            }
            dormir(i++);
        }
    }

    private String ler(HttpRequest.Builder b, boolean repetir) {
        HttpRequest p = b.build();
        try (InputStream de = pedir(p, repetir).body()) {
            return new String(de.readAllBytes(), StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw semResposta(p, e);
        }
    }

    // ── gravar ──

    /**
     * Grava um evento. Só volta depois de ele estar no disco. Sem chave de idempotência não se
     * repete sozinho: não se sabe se a primeira tentativa gravou.
     */
    public Appended append(Event e) {
        return new Appended(Json.parse(ler(json("/v1/events", e.corpo()), e.seguroDeRepetir())));
    }

    /** Grava vários eventos, por ordem. A primeira falha pára o lote; os anteriores ficam. */
    public AppendedBatch appendBatch(List<Event> eventos) {
        return lote(eventos, false, false);
    }

    /**
     * Grava todos os eventos ou nenhum.
     *
     * @param receipt pede um comprovante do lote inteiro
     */
    public AppendedBatch appendAtomic(List<Event> eventos, boolean receipt) {
        return lote(eventos, true, receipt);
    }

    private AppendedBatch lote(List<Event> eventos, boolean atomic, boolean receipt) {
        List<Object> l = new ArrayList<>();
        eventos.forEach(e -> l.add(e.corpo()));
        Map<String, Object> corpo = new LinkedHashMap<>();
        corpo.put("events", l);
        corpo.put("atomic", atomic);
        corpo.put("receipt", receipt);
        boolean repetir = eventos.stream().allMatch(Event::seguroDeRepetir);
        return new AppendedBatch(Json.parse(ler(json("/v1/events", corpo), repetir)));
    }

    // ── consultar ──

    private static String literal(String s) {
        if (s.indexOf('"') >= 0) {
            throw new IllegalArgumentException("a linguagem de consulta não aceita aspas num valor: " + s);
        }
        return '"' + s + '"';
    }

    private static final Pattern ASPAS = Pattern.compile("\"[^\"]*\"");
    private static final Pattern JA_TEM = Pattern.compile("\\bAS\\s+OF\\b", Pattern.CASE_INSENSITIVE);
    private static final Pattern RETURN = Pattern.compile("\\bRETURN\\b", Pattern.CASE_INSENSITIVE);

    static String comAsOf(String gql, Point p) {
        // Dentro de aspas é dado, não sintaxe.
        String fora = ASPAS.matcher(gql).replaceAll(m -> "_".repeat(m.group().length()));
        if (p == null || JA_TEM.matcher(fora).find()) {
            return gql;
        }
        Matcher r = RETURN.matcher(fora);
        int i = r.find() ? r.start() : gql.length();
        return gql.substring(0, i) + " AS OF " + p.gql + " " + gql.substring(i);
    }

    /** O resultado de uma consulta como veio: o JSON das linhas, ou o texto de um EXPLAIN. */
    public String queryText(String gql, Point asOf) {
        return ler(json("/v1/query", Map.of("gql", comAsOf(gql, asOf))), true);
    }

    /** As linhas de uma consulta. */
    public List<Map<String, Object>> query(String gql) {
        return query(gql, null);
    }

    /** As linhas de uma consulta ao banco como estava em {@code asOf}. */
    @SuppressWarnings("unchecked")
    public List<Map<String, Object>> query(String gql, Point asOf) {
        return (List<Map<String, Object>>) Json.parse(queryText(gql, asOf));
    }

    private Object historia(String funcao, String id, History h) {
        StringBuilder q = new StringBuilder(funcao).append('(').append(literal(id));
        if (h.attr != null) {
            q.append(", ").append(literal(h.attr));
        }
        q.append(')');
        if (h.validAt != null) {
            q.append(" VALID AT ").append(literal(h.validAt));
        }
        if (h.asOf != null) {
            q.append(" AS OF ").append(h.asOf.gql);
        }
        if (h.proof) {
            q.append(" WITH PROOF");
        }
        return Json.parse(queryText(q.toString(), null));
    }

    /** Todas as versões de um documento, e a que está em vigor. */
    public Object history(String docId) {
        return history(docId, new History());
    }

    public Object history(String docId, History h) {
        return historia("HISTORY", docId, h);
    }

    /** A cadeia de causas de um evento. */
    public Object why(String eventId) {
        return historia("WHY", eventId, new History());
    }

    // ── provar ──

    /** O pacote de evidência, em JSON, que o {@code heraclitus-verify} confere. */
    public String prove(long... lsns) {
        List<Object> l = new ArrayList<>();
        for (long n : lsns) {
            l.add(n);
        }
        return ler(json("/v1/prove", Map.of("lsns", l)), true);
    }

    /**
     * O estado assinado do log, em JSON, e a prova de que continua o que tinha {@code knownSize}
     * registos (0 se ainda não se conhece nenhum).
     */
    public String signedState(long knownSize) {
        return ler(get("/v1/state?known_size=" + knownSize).timeout(o.timeout), true);
    }

    // ── administrar ──

    /** Uma operação de administração. {@code arg} é texto, ou o que se queira em JSON. */
    public Object admin(String op, Object arg) {
        Map<String, Object> corpo = new LinkedHashMap<>();
        corpo.put("op", op);
        corpo.put("arg", arg);
        Map<?, ?> r = (Map<?, ?>) Json.parse(ler(json("/v1/admin", corpo), false));
        Object m = r.get("message");
        if (!Boolean.TRUE.equals(r.get("ok"))) {
            String texto = m instanceof String ? (String) m : Json.stringify(m);
            throw new HeraclitusException(200, "admin_failed", texto, null);
        }
        return m;
    }

    // ── seguir ──

    /**
     * Dá a {@code f} cada evento do log a partir de {@code fromLsn} e, depois, o que for entrando.
     * Religa sozinho. Acaba quando {@code f} devolve {@code false}, ou se interrompe a thread.
     */
    public void subscribe(long fromLsn, Predicate<StoredEvent> f) {
        long proximo = fromLsn;
        for (int falhas = 0; ; falhas++) {
            HttpRequest p = get("/v1/events?from_lsn=" + proximo).build();
            HeraclitusException falha = null;
            try (InputStream de = pedir(p, true).body();
                    BufferedReader linhas = new BufferedReader(new InputStreamReader(de, StandardCharsets.UTF_8))) {
                for (String linha; (linha = linhas.readLine()) != null; ) {
                    if (linha.isEmpty()) {
                        continue;
                    }
                    Map<?, ?> j = (Map<?, ?>) Json.parse(linha);
                    if (j.containsKey("error")) {
                        falha = new HeraclitusException(
                                503, String.valueOf(j.get("error")), String.valueOf(j.get("message")), null);
                        break;
                    }
                    falhas = 0;
                    StoredEvent e = new StoredEvent(j);
                    if (!f.test(e)) {
                        return;
                    }
                    proximo = e.lsn() + 1;
                }
            } catch (IOException e) {
                falha = semResposta(p, e);
            }
            if (falha != null && (falha.code().equals("unauthenticated") || falhas >= o.retries)) {
                throw falha;
            }
            dormir(falhas);
        }
    }

    // ── ficheiros ──

    private static MessageDigest sha256() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new AssertionError(e);
        }
    }

    private static String hex(MessageDigest d) {
        StringBuilder b = new StringBuilder();
        for (byte x : d.digest()) {
            b.append(String.format("%02x", x));
        }
        return b.toString();
    }

    private static String naRota(String s) {
        return URLEncoder.encode(s, StandardCharsets.UTF_8).replace("+", "%20");
    }

    public Appended putFile(Path caminho, FileUpload f) throws IOException {
        try (InputStream de = Files.newInputStream(caminho)) {
            return putFile(de, f);
        }
    }

    /**
     * Envia um ficheiro de qualquer tamanho, em partes. Os outros só o vêem depois de o servidor
     * conferir o SHA-256 do conjunto.
     */
    public Appended putFile(InputStream de, FileUpload f) throws IOException {
        String envio = "/v1/files/" + naRota(f.uploadId);
        Map<?, ?> r = (Map<?, ?>) Json.parse(ler(get(envio + "/parts").timeout(o.timeout), true));
        Set<Object> ja = new HashSet<>((List<?>) r.get("parts"));
        String dono = "?agent_id=" + naRota(f.record.agentId());
        MessageDigest resumo = sha256();
        long parts = 0;
        long size = 0;
        for (byte[] parte; (parte = de.readNBytes(PART_SIZE)).length > 0; ) {
            parts++;
            size += parte.length;
            resumo.update(parte);
            if (ja.contains(parts)) {
                continue;
            }
            String rota = envio + "/parts/" + parts + dono;
            ler(pedido("PUT", rota, BodyPublishers.ofByteArray(parte)).timeout(o.timeout), true);
        }
        Map<String, Object> file = new LinkedHashMap<>();
        file.put("parts", parts);
        file.put("size", size);
        file.put("sha256", hex(resumo));
        file.put("name", f.name);
        file.put("media_type", f.mediaType);
        Map<String, Object> corpo = f.record.corpo();
        corpo.put("file", file);
        // Concluir relê o ficheiro inteiro no servidor.
        Duration prazo = o.timeout.plusMinutes(size >> 30);
        return new Appended(Json.parse(ler(json(envio, corpo).timeout(prazo), true)));
    }

    /** Abre o ficheiro do registo {@code lsn}. */
    public StoredFile readFile(long lsn) {
        return new StoredFile(pedir(get("/v1/files/" + lsn + "/content").build(), true));
    }

    /** Abre {@code length} bytes do ficheiro, a partir de {@code offset}. */
    public StoredFile readFile(long lsn, long offset, long length) {
        String troco = "bytes=" + offset + "-" + (offset + length - 1);
        return new StoredFile(pedir(get("/v1/files/" + lsn + "/content").header("Range", troco).build(), true));
    }

    /** Baixa o ficheiro para {@code caminho}. Só fica lá se o SHA-256 bater com o do registo. */
    public void downloadFile(long lsn, Path caminho) throws IOException {
        Path provisorio = caminho.resolveSibling(caminho.getFileName() + "." + UUID.randomUUID() + ".parte");
        try (StoredFile f = readFile(lsn)) {
            MessageDigest resumo = sha256();
            try (OutputStream para = Files.newOutputStream(provisorio)) {
                byte[] b = new byte[1 << 17];
                for (int n; (n = f.body().read(b)) > 0; ) {
                    resumo.update(b, 0, n);
                    para.write(b, 0, n);
                }
            }
            if (!hex(resumo).equals(f.sha256())) {
                throw new HeraclitusException(0, "corrupted", "o ficheiro não chegou inteiro", null);
            }
            Files.move(provisorio, caminho, StandardCopyOption.REPLACE_EXISTING);
        } finally {
            Files.deleteIfExists(provisorio);
        }
    }
}
