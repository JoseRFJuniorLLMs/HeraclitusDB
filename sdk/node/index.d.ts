// SPDX-License-Identifier: Apache-2.0
export const PART_SIZE: number;

/** Um LSN, ou uma data (`Date` ou texto ISO 8601). */
export type Point = number | bigint | Date | string;
export type Instant = Date | string | number;

export interface Expect {
  /** Omissão: `doc_id`. */
  attr?: string;
  value: string;
  /** O LSN da última versão que se conhece; sem ele, "ainda não existe nenhuma". */
  lastLsn?: number;
}

export interface EventInput {
  /** A pessoa, o sistema ou o titular a quem o registro pertence. */
  agentId: string;
  sessionId?: string;
  kind?: string;
  /** Texto, bytes, ou qualquer valor que caiba em JSON. */
  content?: string | Uint8Array | unknown;
  attrs?: Record<string, string | number | boolean>;
  /** Os `eventId` de onde este veio. */
  parents?: string[];
  /** Com ela, repetir o mesmo evento não o duplica. */
  idempotencyKey?: string;
  validFrom?: Instant;
  validTo?: Instant;
  expect?: Expect;
  /** Pede o comprovante assinado na resposta. */
  receipt?: boolean;
}

export interface Appended {
  lsn: number;
  eventId: string;
  deduplicated: boolean;
  /** Em JSON, para guardar e conferir com o `heraclitus-verify`. */
  receipt?: string;
}

export interface StoredEvent {
  lsn: number;
  eventId: string;
  agentId: string;
  sessionId: string;
  kind: string;
  /** Texto, ou `hex:...` se não for UTF-8: ver `contentBytes`. */
  content: string;
  attrs: Record<string, string>;
  parents: string[];
  recordedAt: string;
  validFrom: number | null;
  validTo: number | null;
}

export interface FileInfo {
  name: string;
  mediaType: string;
  size: number;
  sha256: string;
}

export interface PutFileOptions extends Omit<EventInput, 'content' | 'idempotencyKey'> {
  uploadId?: string;
  name?: string;
  mediaType?: string;
}

export interface Options {
  token?: string;
  database?: string;
  timeoutMs?: number;
  retries?: number;
  fetch?: typeof fetch;
}

export class HeraclitusError extends Error {
  readonly status: number;
  readonly code: string;
  readonly retryAfterMs?: number;
  get conditionFailed(): boolean;
  get retryable(): boolean;
  get rateLimited(): boolean;
}

export class Heraclitus {
  constructor(url: string | URL, options?: Options);
  withDatabase(database: string): Heraclitus;
  append(event: EventInput): Promise<Appended>;
  appendBatch(
    events: EventInput[],
    options?: { atomic?: boolean; receipt?: boolean },
  ): Promise<{ results: Appended[]; receipt?: string }>;
  query<T = any>(gql: string, options?: { asOf?: Point }): Promise<T>;
  history<T = any>(
    docId: string,
    options?: { attr?: string; validAt?: Date | string; asOf?: Point; proof?: boolean },
  ): Promise<T>;
  why<T = any>(eventId: string, options?: { validAt?: Date | string; asOf?: Point }): Promise<T>;
  prove(lsns: number[]): Promise<string>;
  signedState(knownSize?: number): Promise<string>;
  admin<T = any>(op: string, arg?: unknown): Promise<T>;
  subscribe(fromLsn?: number, options?: { signal?: AbortSignal }): AsyncGenerator<StoredEvent>;
  putFile(
    source: string | Uint8Array | AsyncIterable<Uint8Array>,
    options: PutFileOptions,
  ): Promise<Appended>;
  readFile(
    lsn: number,
    options?: { offset?: number; length?: number; signal?: AbortSignal },
  ): Promise<FileInfo & { body: ReadableStream<Uint8Array> }>;
  downloadFile(lsn: number, path: string): Promise<FileInfo>;
}

export function contentBytes(content: string): Uint8Array;
/** `JSON.parse` que traz os inteiros grandes como BigInt, em vez de os arredondar. */
export function parse(text: string): any;
export function stringify(value: unknown): string;
