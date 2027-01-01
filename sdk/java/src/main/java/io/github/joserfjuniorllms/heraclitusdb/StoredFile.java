// SPDX-License-Identifier: Apache-2.0
package io.github.joserfjuniorllms.heraclitusdb;

import java.io.IOException;
import java.io.InputStream;
import java.net.URLDecoder;
import java.net.http.HttpHeaders;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;

/** O ficheiro de um registo. Fecha-se no fim da leitura. */
public final class StoredFile implements AutoCloseable {
    private final HttpHeaders h;
    private final InputStream body;

    StoredFile(HttpResponse<InputStream> r) {
        h = r.headers();
        body = r.body();
    }

    public String name() {
        String d = h.firstValue("content-disposition").orElse("");
        int i = d.indexOf("''");
        // O `+` é dele próprio num cabeçalho, e o URLDecoder tomava-o por um espaço.
        return i < 0 ? "" : URLDecoder.decode(d.substring(i + 2).replace("+", "%2B"), StandardCharsets.UTF_8);
    }

    public String mediaType() {
        return h.firstValue("content-type").orElse("");
    }

    /** O tamanho do ficheiro inteiro. */
    public long size() {
        return h.firstValue("content-range")
                .map(r -> Long.parseLong(r.substring(r.indexOf('/') + 1)))
                .orElseGet(() -> h.firstValueAsLong("content-length").orElse(-1));
    }

    public String sha256() {
        return h.firstValue("etag").orElse("").replace("\"", "");
    }

    public InputStream body() {
        return body;
    }

    @Override
    public void close() throws IOException {
        body.close();
    }
}
