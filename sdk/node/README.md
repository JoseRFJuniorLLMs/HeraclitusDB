# heraclitusdb para Node

Cliente do **HeraclitusDB** por HTTP. Precisa do Node 22 ou mais novo e não traz dependências.

```bash
npm install ./sdk/node
```

```js
import { Heraclitus } from 'heraclitusdb';

const db = new Heraclitus('http://127.0.0.1:7475', { token: process.env.HERACLITUS_TOKEN });

const r = await db.append({
  agentId: 'protocolo',
  kind: 'Oficio',
  content: 'texto da primeira versão',
  attrs: { doc_id: 'of-12' },
  validFrom: '2026-03-01',
  expect: { value: 'of-12' }, // só se ainda não existir
  idempotencyKey: 'of-12-v1',
  receipt: true,
});

const linhas = await db.query('MATCH (n) WHERE n.doc_id = "of-12" RETURN n.lsn, n.content');
const versoes = await db.history('of-12', { validAt: '2026-03-10' });

const f = await db.putFile('laudo.pdf', { agentId: 'protocolo', name: 'laudo.pdf', mediaType: 'application/pdf' });
await db.downloadFile(f.lsn, 'copia.pdf'); // confere o SHA-256

for await (const e of db.subscribe(r.lsn)) console.log(e.lsn, e.kind);
```

Os inteiros que não cabem num `number` vêm como `BigInt`: um comprovante com um carimbo de tempo arredondado
deixava de conferir. Use `stringify`, do mesmo pacote, para os escrever.

## Bom saber

- **Repetir sem duplicar:** com `idempotencyKey`, o cliente repete sozinho quando a rede falha, e o servidor
  não grava duas vezes. Sem ela, uma falha volta como erro, porque não se sabe se gravou.
- **Condição:** `expect` grava só se ninguém mexeu no documento entretanto. Se mexeu, o erro diz
  `conditionFailed`.
- **Arquivos grandes:** vão em partes de 4 MiB. Com o mesmo `uploadId`, um envio interrompido continua
  de onde parou.
- **Bancos:** `withDatabase('saude')` escolhe o banco de um órgão no mesmo servidor.
- **TLS:** o cliente fala com o endereço HTTP do servidor. Fora da própria máquina, ponha o servidor
  atrás de TLS: o token vai em cada pedido.
- **Comprovantes:** guarde o `receipt` como veio. O `heraclitus-verify` confere-o sem o banco.

O roteiro de `sdk/conformidade.py` corre igual em todos os clientes, contra um servidor de verdade.

## Licença

[Apache 2.0](LICENSE). Copyright 2026 Jose R F Junior. Pode entrar num programa seu, de código aberto ou
fechado. Vale para este cliente; o servidor do HeraclitusDB continua sob a GPL 2.0.
