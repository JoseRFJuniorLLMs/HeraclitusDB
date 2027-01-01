// SPDX-License-Identifier: Apache-2.0
package io.github.joserfjuniorllms.heraclitusdb;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.SequenceInputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * O roteiro comum aos clientes, contra um servidor de verdade: ver sdk/conformidade.py. Um programa
 * em vez de um teste do JUnit, para não precisar de nenhum pacote.
 */
final class Conformidade {
    private static final String X = UUID.randomUUID().toString().substring(0, 8);

    private static void certo(boolean c, Object oque) {
        if (!c) {
            throw new AssertionError(oque);
        }
    }

    private static void recusa(String codigo, Runnable f) {
        try {
            f.run();
        } catch (HeraclitusException e) {
            certo(e.code().equals(codigo), "queria " + codigo + ", veio " + e.code() + ": " + e.getMessage());
            return;
        }
        throw new AssertionError("não recusou com " + codigo);
    }

    public static void main(String[] args) throws IOException {
        String j = "{\"a\":[1,-2.5,\"é\\u0001\\\"\",null,true],\"ts\":117234567890123457,\"g\":18446744073709551615}";
        certo(Json.stringify(Json.parse(j)).equals(j), Json.stringify(Json.parse(j)));
        for (String mau : List.of("", "{", "[1,]", "{\"a\" 1}", "1 2", "\"\\x\"", "-")) {
            try {
                Json.parse(mau);
            } catch (IllegalArgumentException e) {
                continue;
            }
            throw new AssertionError("aceitou " + mau);
        }
        certo(Heraclitus.comAsOf("MATCH (n) WHERE n.a = \"RETURN\" RETURN n", Point.lsn(7))
                .equals("MATCH (n) WHERE n.a = \"RETURN\"  AS OF LSN 7 RETURN n"), "as of");

        String url = System.getenv("HERACLITUS_URL");
        Heraclitus db = Heraclitus.connect(url).token(System.getenv("HERACLITUS_TOKEN")).build();
        acimaDoLimite(db);
        gravar(db);
        ficheiros(db);
        bancos(db, url);
    }

    /** Sem chave de idempotência, acima do limite de pedidos: nada se perde nem se repete. */
    private static void acimaDoLimite(Heraclitus db) {
        ExecutorService fios = Executors.newFixedThreadPool(150);
        List<CompletableFuture<?>> envios = new ArrayList<>();
        for (int i = 0; i < 300; i++) {
            Event e = new Event("a").content("n" + i).attr("rajada", X);
            envios.add(CompletableFuture.runAsync(() -> db.append(e), fios));
        }
        envios.forEach(CompletableFuture::join);
        fios.shutdown();
        List<Map<String, Object>> gravados =
                db.query("MATCH (n) WHERE n.rajada = \"" + X + "\" RETURN n LIMIT 1000");
        long unicos = gravados.stream().map(n -> n.get("content")).distinct().count();
        certo(gravados.size() == 300 && unicos == 300, gravados.size() + " gravados, " + unicos + " diferentes");
    }

    private static void gravar(Heraclitus db) {
        String doc = "of-" + X;
        Event v1 = new Event("protocolo").kind("Oficio").content("primeira versão").attr("doc_id", doc)
                .attr("folhas", 3).validFrom("2026-03-01").idempotencyKey(doc + "-v1").expectNew(doc).receipt();
        Appended r = db.append(v1);
        certo(!r.deduplicated() && r.eventId().length() == 26 && r.receipt() != null, r.lsn());
        Appended outra = db.append(v1);
        certo(outra.deduplicated() && outra.lsn() == r.lsn(), outra.lsn());
        recusa("idempotency_conflict", () -> db.append(v1.content("outro")));
        recusa("condition_failed", () -> db.append(new Event("a").attr("doc_id", doc).expectNew(doc)));

        AppendedBatch lote = db.appendAtomic(
                List.of(
                        new Event("protocolo").kind("Oficio").content("segunda versão").attr("doc_id", doc)
                                .validFrom(Instant.parse("2026-03-10T00:00:00Z")).expect(doc, r.lsn()),
                        new Event("protocolo").kind("Despacho").content(new byte[] {0, -1}).parent(r.eventId())),
                true);
        List<Appended> l = lote.results();
        certo(l.get(1).lsn() == l.get(0).lsn() + 1 && lote.receipt() != null, l.get(1).lsn());

        certo(Json.stringify(db.history(doc)).contains("segunda"), "história");
        Object antes = db.history(doc, new History().asOf(Point.lsn(r.lsn() + 1)));
        certo(!Json.stringify(antes).contains("segunda"), antes);
        Object emMarco = db.history(doc, new History().validAt("2026-03-05"));
        certo(Json.stringify(emMarco).contains("primeira"), emMarco);
        certo(Json.stringify(db.why(l.get(1).eventId())).contains(r.eventId()), "causas");
        try {
            db.history("a\"b");
            throw new AssertionError("aceitou aspas");
        } catch (IllegalArgumentException e) {
            // Como deve ser.
        }
        String q = "MATCH (n) WHERE n.doc_id = \"" + doc + "\" RETURN n.lsn";
        certo(db.query(q).size() == 2, db.query(q));
        certo(db.query(q, Point.lsn(r.lsn() + 1)).size() == 1, "as of lsn");
        certo(db.query(q, Point.time(Instant.now().minus(Duration.ofDays(1)))).isEmpty(), "as of data");
        recusa("invalid_argument", () -> db.query("ISTO NÃO É NADA"));
        certo(Json.parse(db.prove(r.lsn(), l.get(0).lsn())) instanceof Map, "prova");
        certo(Json.parse(db.signedState(1)) instanceof Map, "estado");

        List<StoredEvent> vistos = new ArrayList<>();
        db.subscribe(r.lsn(), e -> {
            vistos.add(e);
            return vistos.size() < 3;
        });
        certo(vistos.get(0).content().equals("primeira versão"), vistos.get(0).content());
        certo(vistos.get(0).attrs().get("folhas").equals("3"), vistos.get(0).attrs());
        certo(vistos.get(2).lsn() == r.lsn() + 2, vistos.get(2).lsn());
        certo(Arrays.equals(vistos.get(2).contentBytes(), new byte[] {0, -1}), vistos.get(2).content());
        certo(vistos.get(2).recordedAt().isAfter(Instant.now().minusSeconds(300)), vistos.get(2).recordedAt());
        System.out.println("gravar, repetir e condições: ok");
    }

    private static void ficheiros(Heraclitus db) throws IOException {
        byte[] dados = "HeraclitusDB ".repeat((9 << 20) / 13).getBytes(StandardCharsets.UTF_8);
        FileUpload f = new FileUpload(new Event("protocolo")).uploadId("java-" + X).name("laudo nº 1.pdf")
                .mediaType("application/pdf");
        // Um envio que se interrompe depois da primeira parte.
        InputStream falha = new InputStream() {
            @Override
            public int read() throws IOException {
                throw new IOException("a luz faltou");
            }
        };
        try {
            db.putFile(new SequenceInputStream(new ByteArrayInputStream(dados, 0, 5 << 20), falha), f);
            throw new AssertionError("não falhou");
        } catch (IOException e) {
            certo(e.getMessage().contains("luz"), e);
        }
        Appended r = db.putFile(new ByteArrayInputStream(dados), f);
        try (StoredFile t = db.readFile(r.lsn(), (4 << 20) - 5, 10)) {
            byte[] troco = Arrays.copyOfRange(dados, (4 << 20) - 5, (4 << 20) + 5);
            certo(Arrays.equals(t.body().readAllBytes(), troco), "troço");
            certo(t.size() == dados.length && t.sha256().length() == 64, t.size());
            certo(t.name().equals("laudo nº 1.pdf") && t.mediaType().equals("application/pdf"), t.name());
        }
        Path pasta = Files.createTempDirectory("heraclitus-");
        db.downloadFile(r.lsn(), pasta.resolve("laudo.pdf"));
        certo(Arrays.equals(Files.readAllBytes(pasta.resolve("laudo.pdf")), dados), "baixado");
        Files.delete(pasta.resolve("laudo.pdf"));
        Files.delete(pasta); // falha se tiver ficado lá mais alguma coisa
        recusa("not_found", () -> db.readFile(999_999_999));
        System.out.println("ficheiros em partes: ok");
    }

    private static void bancos(Heraclitus db, String url) {
        String banco = "j" + X;
        db.admin("database-create", banco);
        recusa("admin_failed", () -> db.admin("database-create", "Nome Mau!"));
        Map<?, ?> ana = (Map<?, ?>) db.admin("user-create", Map.of(
                "principal", "ana-" + banco, "roles", List.of("writer", "reader"), "databases", List.of(banco)));
        Heraclitus dela = Heraclitus.connect(url).token((String) ana.get("token")).database(banco).build();
        certo(dela.append(new Event("ana").content("só aqui")).lsn() == 0, "lsn");
        recusa("permission_denied", () -> dela.admin("users", null));
        recusa("unauthenticated", () -> dela.withDatabase("principal").query("MATCH (n) RETURN n"));
        db.admin("user-block", "ana-" + banco);
        recusa("unauthenticated", () -> dela.append(new Event("ana")));
        System.out.println("bancos e utilizadores: ok");
    }
}
