// SPDX-License-Identifier: Apache-2.0
package io.github.joserfjuniorllms.heraclitusdb;

import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

/** O resultado de gravar vários eventos. */
public final class AppendedBatch {
    private final List<Appended> results;
    private final String receipt;

    AppendedBatch(Object r) {
        Map<?, ?> m = (Map<?, ?>) r;
        results = ((List<?>) m.get("results")).stream().map(Appended::new).collect(Collectors.toUnmodifiableList());
        Object v = m.get("receipt");
        receipt = v == null ? null : Json.stringify(v);
    }

    public List<Appended> results() {
        return results;
    }

    /** O comprovante do lote inteiro, se foi pedido. */
    public String receipt() {
        return receipt;
    }
}
