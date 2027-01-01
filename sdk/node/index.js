// SPDX-License-Identifier: Apache-2.0
// Cliente do HeraclitusDB por HTTP, sem dependências.
import { createHash, randomUUID } from 'node:crypto';
import { createReadStream } from 'node:fs';
import { open, rename, rm } from 'node:fs/promises';
import { setTimeout as esperar } from 'node:timers/promises';

export const PART_SIZE = 4 << 20;

export class HeraclitusError extends Error {
  /** @param {number} status 0 se o servidor nem respondeu */
  constructor(message, { status = 0, code = 'unavailable', retryAfterMs, cause } = {}) {
    super(message, { cause });
    this.name = 'HeraclitusError';
    this.status = status;
    this.code = code;
    this.retryAfterMs = retryAfterMs;
  }
  /** A condição de `expect` já não era verdade: nada foi gravado. */
  get conditionFailed() {
    return this.code === 'condition_failed';
  }
  /** Vale a pena tentar outra vez. */
  get retryable() {
    return this.status === 0 || this.status === 429 || this.status === 503;
  }
  /** Passou do limite de pedidos. O servidor recusou-o sem o correr: nada foi gravado. */
  get rateLimited() {
    return this.code === 'too_many_requests';
  }
}

/**
 * JSON sem estragar números. Um carimbo de tempo do banco tem mais algarismos do que
 * um `number` guarda, e arredondá-lo invalidava um comprovante: vem como BigInt.
 */
export const parse = (texto) =>
  JSON.parse(texto, (_, v, { source } = {}) =>
    typeof v === 'number' && !Number.isSafeInteger(v) && /^-?\d+$/.test(source) ? BigInt(source) : v,
  );
export const stringify = (valor) =>
  JSON.stringify(valor, (_, v) => (typeof v === 'bigint' ? JSON.rawJSON(String(v)) : v));

const instante = (v) => (v instanceof Date ? v.toISOString() : v);

function literal(v) {
  const s = String(v);
  if (s.includes('"')) throw new TypeError(`a linguagem de consulta não aceita aspas num valor: ${s}`);
  return `"${s}"`;
}
/** Um número é um LSN; uma data ou um texto, um instante. */
const ponto = (v) =>
  typeof v === 'number' || typeof v === 'bigint' ? `LSN ${v}` : `TIMESTAMP ${literal(instante(v))}`;

function comAsOf(gql, asOf) {
  if (asOf === undefined || asOf === null) return gql;
  // Dentro de aspas é dado, não sintaxe.
  const fora = gql.replace(/"[^"]*"/g, (m) => '_'.repeat(m.length));
  if (/\bAS\s+OF\b/i.test(fora)) return gql;
  const i = fora.search(/\bRETURN\b/i);
  const clausula = ` AS OF ${ponto(asOf)} `;
  return i < 0 ? gql.trimEnd() + clausula : gql.slice(0, i) + clausula + gql.slice(i);
}

/** Um evento como o servidor o lê. */
function evento(e) {
  const { agentId, sessionId, kind, content, attrs, parents, idempotencyKey, receipt, expect } = e;
  const j = {
    agent_id: agentId,
    session_id: sessionId,
    kind,
    attrs,
    parents,
    idempotency_key: idempotencyKey,
    receipt,
    valid_from: instante(e.validFrom),
    valid_to: instante(e.validTo),
  };
  if (content instanceof Uint8Array) j.content_base64 = Buffer.from(content).toString('base64');
  else j.content = content;
  if (expect) j.expect = { attr: expect.attr ?? '', value: String(expect.value), last_lsn: expect.lastLsn };
  return j;
}

const gravado = (r) => ({
  lsn: r.lsn,
  eventId: r.event_id,
  deduplicated: r.deduplicated,
  ...(r.receipt && { receipt: stringify(r.receipt) }),
});

/** Os bytes do conteúdo de um evento lido. */
export function contentBytes(content) {
  return content.startsWith('hex:') ? Buffer.from(content.slice(4), 'hex') : Buffer.from(content);
}

async function* emPartes(origem) {
  if (origem instanceof Uint8Array) origem = [origem];
  let parte = Buffer.alloc(PART_SIZE);
  let n = 0;
  for await (let b of origem) {
    if (typeof b === 'string') b = Buffer.from(b);
    for (let i = 0; i < b.length; ) {
      const cabe = Math.min(b.length - i, PART_SIZE - n);
      parte.set(b.subarray(i, i + cabe), n);
      i += cabe;
      n += cabe;
      if (n === PART_SIZE) {
        yield parte;
        parte = Buffer.alloc(PART_SIZE);
        n = 0;
      }
    }
  }
  if (n > 0) yield parte.subarray(0, n);
}

export class Heraclitus {
  #url;
  #opcoes;

  constructor(url, { token, database, timeoutMs = 30_000, retries = 3, fetch = globalThis.fetch } = {}) {
    this.#url = String(url).replace(/\/+$/, '');
    this.#opcoes = { token, database, timeoutMs, retries, fetch };
  }

  /** O mesmo servidor e a mesma credencial, noutro banco. */
  withDatabase(database) {
    return new Heraclitus(this.#url, { ...this.#opcoes, database });
  }

  async #pedir(metodo, rota, { corpo, bytes, cabecalhos, repetir = true, timeoutMs, signal } = {}) {
    const { token, database, retries, fetch } = this.#opcoes;
    const headers = { ...cabecalhos };
    if (token) headers.authorization = `Bearer ${token}`;
    if (database) headers['x-heraclitus-database'] = database;
    if (corpo !== undefined) headers['content-type'] = 'application/json';
    const body = corpo === undefined ? bytes : stringify(corpo);
    const prazo = timeoutMs ?? this.#opcoes.timeoutMs;
    const inicio = Date.now();
    let limitado = 0;
    for (let tentativa = 0; ; ) {
      let falha;
      try {
        const sinais = [signal, prazo > 0 ? AbortSignal.timeout(prazo) : undefined].filter(Boolean);
        const r = await fetch(this.#url + rota, {
          method: metodo,
          headers,
          body,
          signal: sinais.length ? AbortSignal.any(sinais) : undefined,
        });
        if (r.ok) return r;
        const texto = await r.text();
        let e = {};
        try {
          e = JSON.parse(texto);
        } catch {}
        falha = new HeraclitusError(e.message ?? (texto || r.statusText), {
          status: r.status,
          code: e.error ?? 'internal',
          retryAfterMs: e.retry_after_ms,
        });
      } catch (e) {
        if (signal?.aborted) throw e;
        falha = new HeraclitusError(`${metodo} ${rota}: ${e.cause?.message ?? e.message}`, { cause: e });
      }
      // O que passou do limite não correu: repete-se sempre, até ao prazo.
      if (falha.rateLimited && retries > 0) {
        const ms = Math.max(falha.retryAfterMs ?? 0, 50 * 2 ** Math.min(limitado++, 4)) * (1 + Math.random());
        if (prazo > 0 && Date.now() - inicio + ms > prazo) throw falha;
        await esperar(ms, undefined, { signal });
        continue;
      }
      if (!repetir || !falha.retryable || tentativa >= retries) throw falha;
      await esperar(200 * 2 ** tentativa++ * (1 + Math.random()));
    }
  }

  async #texto(...args) {
    return (await this.#pedir(...args)).text();
  }

  async #gravar(corpo, repetir) {
    return parse(await this.#texto('POST', '/v1/events', { corpo, repetir }));
  }

  /** Grava um evento. Só volta depois de ele estar no disco. */
  async append(e) {
    // Sem chave não se sabe se a primeira tentativa gravou: não se repete sozinho.
    return gravado(await this.#gravar(evento(e), !!e.idempotencyKey));
  }

  /** Grava vários; com `atomic`, todos ou nenhum. */
  async appendBatch(eventos, { atomic = false, receipt = false } = {}) {
    const repetir = eventos.every((e) => e.idempotencyKey);
    const r = await this.#gravar({ events: eventos.map(evento), atomic, receipt }, repetir);
    return {
      results: r.results.map(gravado),
      ...(r.receipt && { receipt: stringify(r.receipt) }),
    };
  }

  /** As linhas de uma consulta. `asOf` é um LSN (número) ou uma data. */
  async query(gql, { asOf } = {}) {
    const texto = await this.#texto('POST', '/v1/query', { corpo: { gql: comAsOf(gql, asOf) } });
    try {
      return parse(texto);
    } catch {
      return texto; // o plano de um EXPLAIN
    }
  }

  /** Todas as versões de um documento, e a que está em vigor. */
  history(docId, { attr, validAt, asOf, proof } = {}) {
    let q = `HISTORY(${literal(docId)}${attr ? `, ${literal(attr)}` : ''})`;
    if (validAt !== undefined) q += ` VALID AT ${literal(instante(validAt))}`;
    if (asOf !== undefined) q += ` AS OF ${ponto(asOf)}`;
    return this.query(q + (proof ? ' WITH PROOF' : ''));
  }

  /** A cadeia de causas de um evento. */
  why(eventId, { validAt, asOf } = {}) {
    let q = `WHY(${literal(eventId)})`;
    if (validAt !== undefined) q += ` VALID AT ${literal(instante(validAt))}`;
    if (asOf !== undefined) q += ` AS OF ${ponto(asOf)}`;
    return this.query(q);
  }

  /** O pacote de evidência, em texto, para o `heraclitus-verify`. */
  prove(lsns) {
    return this.#texto('POST', '/v1/prove', { corpo: { lsns } });
  }

  /** O estado assinado do log, em texto, e a prova de que continua o de `knownSize` registos. */
  signedState(knownSize = 0) {
    return this.#texto('GET', `/v1/state?known_size=${knownSize}`);
  }

  /** Uma operação de administração. Falha se o servidor a recusar. */
  async admin(op, arg) {
    const r = parse(await this.#texto('POST', '/v1/admin', { corpo: { op, arg }, repetir: false }));
    if (!r.ok) {
      const m = typeof r.message === 'string' ? r.message : stringify(r.message);
      throw new HeraclitusError(m, { status: 200, code: 'admin_failed' });
    }
    return r.message;
  }

  /** O log a partir de `fromLsn` e, depois, o que for entrando. Religa sozinho. */
  async *subscribe(fromLsn = 0, { signal } = {}) {
    let proximo = fromLsn;
    for (let falhas = 0; ; ) {
      try {
        const rota = `/v1/events?from_lsn=${proximo}`;
        const r = await this.#pedir('GET', rota, { timeoutMs: 0, signal });
        let resto = '';
        const texto = new TextDecoder();
        for await (const b of r.body) {
          resto += texto.decode(b, { stream: true });
          const linhas = resto.split('\n');
          resto = linhas.pop();
          for (const linha of linhas) {
            if (!linha) continue;
            const e = parse(linha);
            if (e.error) throw new HeraclitusError(e.message, { status: 503, code: e.error });
            falhas = 0;
            proximo = Number(e.lsn) + 1;
            yield {
              lsn: e.lsn,
              eventId: e.id,
              agentId: e.agent_id,
              sessionId: e.session_id,
              kind: e.kind,
              content: e.content,
              attrs: e.attrs,
              parents: e.parents,
              recordedAt: e.recorded_at,
              validFrom: e.valid_from,
              validTo: e.valid_to,
            };
          }
        }
      } catch (e) {
        if (signal?.aborted) return;
        const mortal = e instanceof HeraclitusError && (!e.retryable || e.code === 'unauthenticated');
        if (mortal || ++falhas > this.#opcoes.retries) throw e;
      }
      await esperar(200 * 2 ** falhas);
    }
  }

  /**
   * Envia um ficheiro de qualquer tamanho, em partes. `origem` é um caminho, um
   * Buffer ou um stream. Com o mesmo `uploadId`, um envio interrompido continua.
   */
  async putFile(origem, { uploadId = randomUUID(), name = '', mediaType = '', ...registo }) {
    const envio = `/v1/files/${encodeURIComponent(uploadId)}`;
    const ja = new Set(parse(await this.#texto('GET', `${envio}/parts`)).parts);
    const dono = encodeURIComponent(registo.agentId);
    const resumo = createHash('sha256');
    let [parts, size] = [0, 0];
    if (typeof origem === 'string') origem = createReadStream(origem, { highWaterMark: 1 << 20 });
    for await (const bytes of emPartes(origem)) {
      parts++;
      size += bytes.length;
      resumo.update(bytes);
      if (ja.has(parts)) continue;
      await this.#texto('PUT', `${envio}/parts/${parts}?agent_id=${dono}`, { bytes });
    }
    const file = { parts, size, sha256: resumo.digest('hex'), name, media_type: mediaType };
    // Concluir relê o ficheiro inteiro no servidor.
    const timeoutMs = this.#opcoes.timeoutMs && this.#opcoes.timeoutMs + 60_000 * Math.floor(size / 2 ** 30);
    const corpo = { ...evento(registo), file };
    return gravado(parse(await this.#texto('POST', envio, { corpo, timeoutMs })));
  }

  /** Lê o ficheiro do registo `lsn`: `{ name, mediaType, size, sha256, body }`, com `body` um stream. */
  async readFile(lsn, { offset = 0, length = 0, signal } = {}) {
    const inteiro = offset === 0 && length === 0;
    const cabecalhos = inteiro ? {} : { range: `bytes=${offset}-${length ? offset + length - 1 : ''}` };
    const r = await this.#pedir('GET', `/v1/files/${lsn}/content`, { cabecalhos, timeoutMs: 0, signal });
    const total = r.headers.get('content-range')?.split('/')[1] ?? r.headers.get('content-length');
    const nome = r.headers.get('content-disposition')?.split("''")[1] ?? '';
    return {
      name: decodeURIComponent(nome),
      mediaType: r.headers.get('content-type') ?? '',
      size: Number(total),
      sha256: (r.headers.get('etag') ?? '').replaceAll('"', ''),
      body: r.body,
    };
  }

  /** Baixa o ficheiro para `caminho`. Só fica lá se o SHA-256 bater com o do registo. */
  async downloadFile(lsn, caminho) {
    const { body, ...info } = await this.readFile(lsn);
    const provisorio = `${caminho}.${randomUUID()}.parte`;
    const f = await open(provisorio, 'wx');
    try {
      const resumo = createHash('sha256');
      try {
        for await (const b of body) {
          resumo.update(b);
          await f.write(b);
        }
        await f.sync();
      } finally {
        await f.close();
      }
      if (resumo.digest('hex') !== info.sha256) {
        throw new HeraclitusError('o ficheiro não chegou inteiro', { code: 'corrupted' });
      }
      await rename(provisorio, caminho);
    } catch (e) {
      await rm(provisorio, { force: true });
      throw e;
    }
    return info;
  }
}
