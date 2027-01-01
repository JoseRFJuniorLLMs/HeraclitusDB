// SPDX-License-Identifier: Apache-2.0
package io.github.joserfjuniorllms.heraclitusdb;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Um evento a gravar. Cada método devolve o mesmo evento, para se encadearem. */
public final class Event {
    private final Map<String, Object> corpo = new LinkedHashMap<>();
    private final Map<String, Object> attrs = new LinkedHashMap<>();
    private final List<Object> parents = new ArrayList<>();

    /** @param agentId a pessoa, o sistema ou o titular a quem o registo pertence */
    public Event(String agentId) {
        corpo.put("agent_id", agentId);
    }

    private Event por(String nome, Object v) {
        corpo.put(nome, v);
        return this;
    }

    public Event session(String sessionId) {
        return por("session_id", sessionId);
    }

    public Event kind(String kind) {
        return por("kind", kind);
    }

    public Event content(String texto) {
        corpo.remove("content_base64");
        return por("content", texto);
    }

    public Event content(byte[] bytes) {
        corpo.remove("content");
        return por("content_base64", Base64.getEncoder().encodeToString(bytes));
    }

    public Event attr(String nome, Object valor) {
        attrs.put(nome, String.valueOf(valor));
        return por("attrs", attrs);
    }

    /** O identificador de um evento de onde este veio. Pode haver vários. */
    public Event parent(String eventId) {
        parents.add(eventId);
        return por("parents", parents);
    }

    /** Com ela, repetir o mesmo evento não o duplica. */
    public Event idempotencyKey(String chave) {
        return por("idempotency_key", chave);
    }

    /** Desde quando o facto vale: uma data ISO 8601, como {@code 2026-03-10}. */
    public Event validFrom(String data) {
        return por("valid_from", data);
    }

    public Event validFrom(Instant quando) {
        return validFrom(quando.toString());
    }

    public Event validTo(String data) {
        return por("valid_to", data);
    }

    public Event validTo(Instant quando) {
        return validTo(quando.toString());
    }

    /** Grava só se ainda não existir nenhum registo com {@code doc_id} igual a {@code valor}. */
    public Event expectNew(String valor) {
        return expect("doc_id", valor, null);
    }

    /** Grava só se o último registo desse documento ainda for o {@code lastLsn}. */
    public Event expect(String valor, long lastLsn) {
        return expect("doc_id", valor, lastLsn);
    }

    /** @param lastLsn {@code null} para "ainda não existe nenhum" */
    public Event expect(String attr, String valor, Long lastLsn) {
        Map<String, Object> e = new LinkedHashMap<>();
        e.put("attr", attr);
        e.put("value", valor);
        e.put("last_lsn", lastLsn);
        return por("expect", e);
    }

    /** Pede o comprovante assinado na resposta. */
    public Event receipt() {
        return por("receipt", true);
    }

    Map<String, Object> corpo() {
        return new LinkedHashMap<>(corpo);
    }

    boolean seguroDeRepetir() {
        return corpo.get("idempotency_key") != null;
    }

    String agentId() {
        return String.valueOf(corpo.get("agent_id"));
    }
}
