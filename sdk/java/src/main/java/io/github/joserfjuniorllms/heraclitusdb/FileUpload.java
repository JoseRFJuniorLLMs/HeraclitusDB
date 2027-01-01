// SPDX-License-Identifier: Apache-2.0
package io.github.joserfjuniorllms.heraclitusdb;

import java.util.UUID;

/** Os dados de um ficheiro a enviar. */
public final class FileUpload {
    final Event record;
    String uploadId = UUID.randomUUID().toString();
    String name = "";
    String mediaType = "";

    /** @param record o registo, sem conteúdo nem chave de idempotência: identifica-o o envio */
    public FileUpload(Event record) {
        this.record = record;
    }

    /** Com o mesmo, um envio interrompido continua onde ia. */
    public FileUpload uploadId(String id) {
        uploadId = id;
        return this;
    }

    public FileUpload name(String nome) {
        name = nome;
        return this;
    }

    public FileUpload mediaType(String tipo) {
        mediaType = tipo;
        return this;
    }
}
