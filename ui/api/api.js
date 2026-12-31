'use strict';
const $ = (id) => document.getElementById(id);
function el(nome, props, ...filhos) {
  const e = Object.assign(document.createElement(nome), props);
  e.append(...filhos.filter((f) => f != null));
  return e;
}
/** O pouco de Markdown que a descrição usa: parágrafos, `código` e tabelas. */
function texto(md = '') {
  const linha = (s) => s.split('`').map((p, i) => (i % 2 ? el('code', { textContent: p }) : p));
  return md.split('\n\n').map((b) => {
    if (!b.startsWith('|')) return el('p', {}, ...linha(b));
    const [cabeca, , ...resto] = b.split('\n').map((l) => l.slice(1, -1).split('|').map((c) => c.trim()));
    const fila = (tipo) => (l) => el('tr', {}, ...l.map((c) => el(tipo, {}, ...linha(c))));
    return el('div', { className: 'rolar' }, el('table', {}, fila('th')(cabeca), ...resto.map(fila('td'))));
  });
}
let api;
const abrir = (o) => (o.$ref ? o.$ref.slice(2).split('/').reduce((a, k) => a[k], api) : o);
function tipoDe(s) {
  if (s.$ref) return s.$ref.split('/').pop();
  if (s.oneOf) return s.oneOf.map(tipoDe).join(' ou ');
  if (s.allOf) return s.allOf.map(tipoDe).join(' com ');
  if (s.type === 'array') return `lista de ${tipoDe(s.items ?? {})}`;
  const nomes = { string: 'texto', integer: 'inteiro', number: 'número', boolean: 'sim ou não', object: 'objeto', null: 'nada' };
  return [s.type ?? 'qualquer valor'].flat().map((t) => nomes[t] ?? t).join(', ');
}
function campos(s) {
  const obrigatorios = s.required ?? [];
  const filas = Object.entries(s.properties ?? {}).map(([n, p]) =>
    el('tr', {},
      el('td', {}, el('code', { textContent: n }), obrigatorios.includes(n) ? ' (obrigatório)' : ''),
      el('td', { textContent: tipoDe(p) }),
      el('td', { className: 'texto', textContent: (p.enum ?? []).join(', ') || (abrir(p).description ?? '') })));
  return el('div', { className: 'rolar' }, el('table', {}, ...filas));
}
const bonito = (t) => {
  // Não se volta a escrever o JSON: arredondava os números grandes.
  let r = '', nivel = 0, dentro = false;
  try { JSON.parse(t); } catch { return t; }
  for (let i = 0; i < t.length; i++) {
    const c = t[i];
    if (dentro) { r += c; if (c === '\\') r += t[++i]; else if (c === '"') dentro = false; continue; }
    if (c === '"') { dentro = true; r += c; }
    else if ('{['.includes(c)) { r += /^\s*[}\]]/.test(t.slice(i + 1, i + 9)) ? c : c + '\n' + '  '.repeat(++nivel); if (r.endsWith(c)) nivel++; }
    else if ('}]'.includes(c)) { nivel--; r = r.endsWith('{') || r.endsWith('[') ? r + c : `${r}\n${'  '.repeat(nivel)}${c}`; }
    else if (c === ',') r += ',\n' + '  '.repeat(nivel);
    else if (c === ':') r += ': ';
    else if (!/\s/.test(c)) r += c;
  }
  return r;
};

function experimentar(metodo, rota, o) {
  const params = o.parameters.map(abrir).filter((p) => p.name !== 'X-Heraclitus-Database');
  const entradas = params.map((p) => {
    const i = el('input', { value: p.example ?? '', required: !!p.required, id: `${o.operationId}-${p.name}` });
    return [p, i];
  });
  const conteudo = Object.entries(o.requestBody?.content ?? {})[0];
  const corpo = conteudo && el('textarea', { className: 'mono', rows: 8, spellcheck: false, ariaLabel: 'Corpo do pedido' });
  let escolha;
  if (conteudo?.[1].examples) {
    const nomes = Object.keys(conteudo[1].examples);
    escolha = el('select', { ariaLabel: 'Exemplo' }, ...nomes.map((n) => el('option', { value: n, textContent: n })));
    escolha.onchange = () => { corpo.value = JSON.stringify(conteudo[1].examples[escolha.value].value, null, 2); };
    escolha.onchange();
  } else if (corpo) {
    corpo.value = 'abc';
  }
  const saida = el('pre', { hidden: true, tabIndex: 0 });
  const curl = el('pre', { hidden: true, tabIndex: 0 });
  const botao = el('button', { textContent: 'Chamar' });
  const f = el('form', {},
    entradas.length ? el('div', { className: 'linha' }, ...entradas.map(([p, i]) =>
      el('div', { className: 'cresce' }, el('label', { htmlFor: i.id, textContent: p.name + (p.required ? '' : ' (opcional)') }), i))) : null,
    escolha, corpo, el('p', {}, botao), curl, saida);
  let parar;
  f.onsubmit = async (e) => {
    e.preventDefault();
    if (parar) return parar.abort();
    const cabecalhos = {};
    let caminho = rota;
    const busca = new URLSearchParams();
    for (const [p, i] of entradas) {
      if (!i.value) continue;
      if (p.in === 'path') caminho = caminho.replace(`{${p.name}}`, encodeURIComponent(i.value));
      else if (p.in === 'query') busca.set(p.name, i.value);
      else cabecalhos[p.name] = i.value;
    }
    if (busca.size) caminho += `?${busca}`;
    if (conteudo) cabecalhos['Content-Type'] = conteudo[0];
    if ($('banco').value) cabecalhos['X-Heraclitus-Database'] = $('banco').value;
    const aspas = (s) => `'${s.replaceAll("'", "'\\''")}'`;
    curl.textContent = [`curl -X ${metodo.toUpperCase()} ${aspas(location.origin + caminho)}`,
      ...($('token').value ? ['-H "Authorization: Bearer $HERACLITUS_TOKEN"'] : []),
      ...Object.entries(cabecalhos).map(([k, v]) => `-H ${aspas(`${k}: ${v}`)}`),
      ...(corpo ? [`--data-binary ${aspas(corpo.value)}`] : [])].join(' \\\n  ');
    if ($('token').value) cabecalhos.Authorization = `Bearer ${$('token').value}`;
    curl.hidden = saida.hidden = false;
    saida.textContent = '...';
    parar = new AbortController();
    botao.textContent = 'Parar';
    try {
      const r = await fetch(caminho.slice(1), { method: metodo.toUpperCase(), headers: cabecalhos, body: corpo?.value, signal: parar.signal });
      const estado = `${r.status} ${r.statusText}\n\n`;
      if (r.headers.get('content-type')?.includes('ndjson')) {
        saida.textContent = estado;
        const t = new TextDecoder();
        for (const l = r.body.getReader(); ;) {
          const { done, value } = await l.read();
          if (done) break;
          saida.textContent = (saida.textContent + t.decode(value, { stream: true })).slice(-100_000);
        }
      } else {
        const t = await r.text();
        saida.textContent = estado + bonito(t).slice(0, 100_000);
      }
    } catch (x) {
      if (x.name !== 'AbortError') saida.textContent = `Não deu: ${x.message}`;
    }
    parar = null;
    botao.textContent = 'Chamar';
  };
  return f;
}

function operacao(metodo, rota, o) {
  const params = o.parameters.map(abrir).filter((p) => p.name !== 'X-Heraclitus-Database');
  const lista = params.map((p) => el('tr', {}, el('td', {}, el('code', { textContent: p.name })), el('td', { className: 'texto' }, p.description)));
  const respostas = Object.entries(o.responses).map(([c, r]) => {
    const s = Object.values(abrir(r).content ?? {})[0]?.schema;
    return el('tr', {}, el('td', {}, el('code', { textContent: c })), el('td', { className: 'texto' }, abrir(r).description), el('td', { textContent: s ? tipoDe(s) : '' }));
  });
  return el('section', { className: 'cartao op', id: o.operationId },
    el('h3', { textContent: o.summary }),
    el('p', { className: 'mono rota' }, el('span', { className: 'metodo', textContent: metodo.toUpperCase() }), rota),
    ...texto(o.description),
    el('p', { className: 'fraco', textContent: `Papel: ${o['x-papel']}` }),
    lista.length ? el('h4', { textContent: 'Parâmetros' }) : null,
    lista.length ? el('div', { className: 'rolar' }, el('table', {}, ...lista)) : null,
    el('details', {}, el('summary', { textContent: 'Respostas' }), el('div', { className: 'rolar' }, el('table', {}, ...respostas))),
    el('details', {}, el('summary', { textContent: 'Experimentar' }), experimentar(metodo, rota, o)));
}

(async () => {
  api = await (await fetch('openapi.json')).json();
  $('versao').textContent = api.info.version;
  $('sobre').append(...texto(api.info.description));
  $('credencial').onsubmit = (e) => e.preventDefault();
  for (const t of api.tags) {
    $('indice').append(el('h2', { textContent: t.name }));
    $('operacoes').append(el('h2', { textContent: t.name }), el('p', { className: 'fraco', textContent: t.description }));
    for (const [rota, metodos] of Object.entries(api.paths))
      for (const [metodo, o] of Object.entries(metodos)) {
        if (o.tags[0] !== t.name) continue;
        $('indice').append(el('a', { href: `#${o.operationId}`, textContent: o.summary }));
        $('operacoes').append(operacao(metodo, rota, o));
      }
  }
  for (const [nome, s] of Object.entries(api.components.schemas))
    $('formas').append(el('h4', { textContent: nome }), s.description ? el('p', { textContent: s.description }) : '', campos(s));
  if (location.hash) $(location.hash.slice(1))?.scrollIntoView();
})();
