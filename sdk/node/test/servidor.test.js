// SPDX-License-Identifier: Apache-2.0
// O roteiro comum aos clientes, contra um servidor de verdade: ver sdk/conformidade.py.
import assert from 'node:assert/strict';
import { createHash, randomUUID } from 'node:crypto';
import { mkdtemp, readFile, readdir } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { Heraclitus, HeraclitusError, contentBytes, parse, stringify } from '../index.js';

test('os números grandes não se arredondam', () => {
  const t = '{"ts":117234567890123457,"n":1.5,"lsn":7}';
  assert.equal(stringify(parse(t)), t);
  assert.equal(parse(t).lsn, 7);
});

const { HERACLITUS_URL: url, HERACLITUS_TOKEN: token } = process.env;

test('roteiro comum', { skip: !url && 'sem HERACLITUS_URL' }, async (t) => {
  const db = new Heraclitus(url, { token });
  const doc = `of-${randomUUID().slice(0, 8)}`;
  const falha = (code) => (e) => e instanceof HeraclitusError && e.code === code;

  await t.test('acima do limite de pedidos não se perde nem se repete nada', async () => {
    const attrs = { rajada: doc };
    const envios = Array.from({ length: 300 }, (_, i) => db.append({ agentId: 'a', content: `n${i}`, attrs }));
    const lsns = new Set((await Promise.all(envios)).map((r) => r.lsn));
    const gravados = await db.query(`MATCH (n) WHERE n.rajada = "${doc}" RETURN n LIMIT 1000`);
    assert.deepEqual([lsns.size, gravados.length, new Set(gravados.map((n) => n.content)).size], [300, 300, 300]);
  });

  await t.test('gravar, repetir e condições', async () => {
    const antes = JSON.parse(await db.signedState());
    const v1 = {
      agentId: 'protocolo',
      kind: 'Oficio',
      content: 'primeira versão',
      attrs: { doc_id: doc, folhas: 3 },
      validFrom: '2026-03-01',
      idempotencyKey: `${doc}-v1`,
      expect: { value: doc },
      receipt: true,
    };
    const r = await db.append(v1);
    assert.ok(!r.deduplicated && r.eventId.length === 26);
    assert.equal(JSON.parse(r.receipt).format !== undefined || Object.keys(JSON.parse(r.receipt)).length > 0, true);
    const outra = await db.append(v1);
    assert.ok(outra.deduplicated && outra.lsn === r.lsn);
    await assert.rejects(db.append({ ...v1, content: 'outro' }), falha('idempotency_conflict'));
    await assert.rejects(
      db.append({ agentId: 'a', attrs: { doc_id: doc }, expect: { value: doc } }),
      (e) => e.conditionFailed && !e.retryable,
    );
    const lote = await db.appendBatch(
      [
        {
          agentId: 'protocolo',
          kind: 'Oficio',
          content: 'segunda versão',
          attrs: { doc_id: doc },
          validFrom: new Date('2026-03-10T00:00:00Z'),
          expect: { value: doc, lastLsn: r.lsn },
        },
        { agentId: 'protocolo', kind: 'Despacho', content: Uint8Array.of(0, 255), parents: [r.eventId] },
      ],
      { atomic: true, receipt: true },
    );
    assert.equal(lote.results[1].lsn, lote.results[0].lsn + 1);
    assert.ok(lote.receipt);

    assert.match(stringify(await db.history(doc)), /segunda/);
    assert.doesNotMatch(stringify(await db.history(doc, { asOf: r.lsn + 1 })), /segunda/);
    assert.match(stringify(await db.history(doc, { validAt: '2026-03-05' })), /primeira/);
    assert.match(stringify(await db.why(lote.results[1].eventId)), new RegExp(r.eventId));
    assert.throws(() => db.history('a"b'), TypeError);
    const q = `MATCH (n) WHERE n.doc_id = "${doc}" RETURN n.lsn`;
    assert.equal((await db.query(q)).length, 2);
    assert.equal((await db.query(q, { asOf: r.lsn + 1 })).length, 1);
    await assert.rejects(db.query('ISTO NÃO É NADA'), falha('invalid_argument'));

    assert.ok(JSON.parse(await db.prove([r.lsn, lote.results[0].lsn])));
    assert.ok(JSON.parse(await db.signedState(antes.size ?? 0)));

    const vistos = [];
    for await (const e of db.subscribe(r.lsn)) {
      vistos.push(e);
      if (vistos.length === 3) break;
    }
    assert.deepEqual(vistos.map((e) => e.lsn), [r.lsn, r.lsn + 1, r.lsn + 2]);
    assert.equal(vistos[0].content, 'primeira versão');
    assert.deepEqual([...contentBytes(vistos[2].content)], [0, 255]);
  });

  await t.test('ficheiros em partes', async () => {
    const dados = Buffer.alloc(9 << 20, 'HeraclitusDB ');
    const opcoes = { agentId: 'protocolo', uploadId: `${doc}-pdf`, name: 'laudo nº 1.pdf', mediaType: 'application/pdf' };
    // Um envio que se interrompe depois da primeira parte.
    const meio = async function* () {
      yield dados.subarray(0, 5 << 20);
      throw new Error('a luz faltou');
    };
    await assert.rejects(db.putFile(meio(), opcoes), /luz/);
    const r = await db.putFile(dados, { ...opcoes, attrs: { doc_id: `${doc}-pdf` } });
    const f = await db.readFile(r.lsn, { offset: (4 << 20) - 5, length: 10 });
    assert.equal(f.size, dados.length);
    assert.equal(f.sha256, createHash('sha256').update(dados).digest('hex'));
    const troco = Buffer.concat(await Array.fromAsync(f.body));
    assert.deepEqual(troco, dados.subarray((4 << 20) - 5, (4 << 20) + 5));
    const pasta = await mkdtemp(join(tmpdir(), 'heraclitus-'));
    const info = await db.downloadFile(r.lsn, join(pasta, 'laudo.pdf'));
    assert.equal(info.name, 'laudo nº 1.pdf');
    assert.ok((await readFile(join(pasta, 'laudo.pdf'))).equals(dados));
    assert.deepEqual(await readdir(pasta), ['laudo.pdf']);
    await assert.rejects(db.readFile(999_999_999), falha('not_found'));
  });

  await t.test('bancos e utilizadores', async () => {
    const banco = `n${randomUUID().slice(0, 8)}`;
    await db.admin('database-create', banco);
    await assert.rejects(db.admin('database-create', 'Nome Mau!'), falha('admin_failed'));
    const ana = await db.admin('user-create', {
      principal: `ana-${banco}`,
      roles: ['writer', 'reader'],
      databases: [banco],
    });
    const dela = new Heraclitus(url, { token: ana.token, database: banco });
    assert.equal((await dela.append({ agentId: 'ana', content: 'só aqui' })).lsn, 0);
    await assert.rejects(dela.admin('users'), falha('permission_denied'));
    await assert.rejects(dela.withDatabase('principal').query('MATCH (n) RETURN n'), HeraclitusError);
    await db.admin('user-block', `ana-${banco}`);
    await assert.rejects(dela.append({ agentId: 'ana' }), (e) => e.status === 401 || e.status === 403);
  });
});
