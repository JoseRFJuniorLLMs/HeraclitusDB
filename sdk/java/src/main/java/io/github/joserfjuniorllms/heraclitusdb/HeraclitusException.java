// SPDX-License-Identifier: Apache-2.0
package io.github.joserfjuniorllms.heraclitusdb;

/** Uma recusa do servidor, ou a falta de resposta dele. */
public final class HeraclitusException extends RuntimeException {
    private static final long serialVersionUID = 1L;

    private final int status;
    private final String code;
    private final long retryAfterMillis;

    HeraclitusException(int status, String code, String message, Throwable cause) {
        this(status, code, message, cause, 0);
    }

    HeraclitusException(int status, String code, String message, Throwable cause, long retryAfterMillis) {
        super(message, cause);
        this.status = status;
        this.code = code;
        this.retryAfterMillis = retryAfterMillis;
    }

    /** O estado HTTP, ou 0 se o servidor nem respondeu. */
    public int status() {
        return status;
    }

    public String code() {
        return code;
    }

    /** A condição de {@link Event#expect} já não era verdade: nada foi gravado. */
    public boolean conditionFailed() {
        return code.equals("condition_failed");
    }

    /** Vale a pena tentar outra vez. */
    public boolean retryable() {
        return status == 0 || status == 429 || status == 503;
    }

    /** Passou do limite de pedidos. O servidor recusou-o sem o correr: nada foi gravado. */
    public boolean rateLimited() {
        return code.equals("too_many_requests");
    }

    /** Quanto o servidor manda esperar, em milissegundos, ou 0 se não o disse. */
    public long retryAfterMillis() {
        return retryAfterMillis;
    }
}
