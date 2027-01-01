// SPDX-License-Identifier: Apache-2.0
package io.github.joserfjuniorllms.heraclitusdb;

import java.time.Instant;

/** O que se quer da história de um documento ou de um evento. */
public final class History {
    String attr;
    String validAt;
    Point asOf;
    boolean proof;

    /** O atributo que identifica o documento; por omissão, {@code doc_id}. */
    public History attr(String nome) {
        attr = nome;
        return this;
    }

    /** A versão que valia nesta data, como {@code 2026-03-10}. */
    public History validAt(String data) {
        validAt = data;
        return this;
    }

    public History validAt(Instant quando) {
        return validAt(quando.toString());
    }

    /** Só o que se sabia neste ponto. */
    public History asOf(Point ponto) {
        asOf = ponto;
        return this;
    }

    /** Junta a prova de cada versão. */
    public History proof() {
        proof = true;
        return this;
    }
}
