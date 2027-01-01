// SPDX-License-Identifier: Apache-2.0
package io.github.joserfjuniorllms.heraclitusdb;

import java.util.Map;

/** O que ficou gravado. */
public final class Appended {
    private final Map<?, ?> r;

    Appended(Object r) {
        this.r = (Map<?, ?>) r;
    }

    public long lsn() {
        return (Long) r.get("lsn");
    }

    public String eventId() {
        return (String) r.get("event_id");
    }

    /** Já lá estava, de um envio anterior igual. */
    public boolean deduplicated() {
        return Boolean.TRUE.equals(r.get("deduplicated"));
    }

    /** O comprovante, em JSON, para guardar e conferir com o {@code heraclitus-verify}. */
    public String receipt() {
        Object v = r.get("receipt");
        return v == null ? null : Json.stringify(v);
    }
}
