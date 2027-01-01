// SPDX-License-Identifier: Apache-2.0
package io.github.joserfjuniorllms.heraclitusdb;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;
import java.util.Map;

/** Um evento lido do log. */
public final class StoredEvent {
    private final Map<?, ?> r;

    StoredEvent(Map<?, ?> r) {
        this.r = r;
    }

    public long lsn() {
        return (Long) r.get("lsn");
    }

    public String eventId() {
        return (String) r.get("id");
    }

    public String agentId() {
        return (String) r.get("agent_id");
    }

    public String sessionId() {
        return (String) r.get("session_id");
    }

    public String kind() {
        return (String) r.get("kind");
    }

    /** O conteúdo em texto, ou {@code hex:...} se não for UTF-8: ver {@link #contentBytes}. */
    public String content() {
        return (String) r.get("content");
    }

    public byte[] contentBytes() {
        String c = content();
        if (!c.startsWith("hex:")) {
            return c.getBytes(StandardCharsets.UTF_8);
        }
        byte[] b = new byte[(c.length() - 4) / 2];
        for (int i = 0; i < b.length; i++) {
            b[i] = (byte) Integer.parseInt(c.substring(4 + 2 * i, 6 + 2 * i), 16);
        }
        return b;
    }

    @SuppressWarnings("unchecked")
    public Map<String, String> attrs() {
        return (Map<String, String>) r.get("attrs");
    }

    @SuppressWarnings("unchecked")
    public List<String> parents() {
        return (List<String>) r.get("parents");
    }

    public Instant recordedAt() {
        return Instant.parse((String) r.get("recorded_at"));
    }
}
