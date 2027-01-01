// SPDX-License-Identifier: Apache-2.0
package io.github.joserfjuniorllms.heraclitusdb;

import java.time.Instant;

/** Um ponto no tempo do banco. */
public final class Point {
    final String gql;

    private Point(String gql) {
        this.gql = gql;
    }

    /** O banco quando tinha {@code n} registos. */
    public static Point lsn(long n) {
        return new Point("LSN " + n);
    }

    /** O que se sabia naquele instante. */
    public static Point time(Instant quando) {
        return new Point("TIMESTAMP \"" + quando + "\"");
    }
}
