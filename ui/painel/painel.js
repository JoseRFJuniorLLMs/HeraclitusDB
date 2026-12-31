// Painel do HeraclitusDB: só leitura, sem dependências. Tudo o que vem da base
// entra na página como texto, nunca como HTML.
"use strict";

let credencial = null; // só na memória desta aba
let banco = ""; // vazio: o da credencial

const $ = (id) => document.getElementById(id);

function el(nome, props = {}, ...filhos) {
  const e = Object.assign(document.createElement(nome), props);
  e.append(...filhos.filter((f) => f !== null && f !== undefined));
  return e;
}

class Falha extends Error {
  constructor(codigo, mensagem) {
    super(mensagem);
    this.codigo = codigo;
  }
}

async function pedir(caminho, corpo) {
  const cab = {};
  if (credencial) cab.authorization = "Bearer " + credencial;
  if (banco) cab["x-heraclitus-database"] = banco;
  if (corpo) cab["content-type"] = "application/json";
  let r;
  try {
    r = await fetch(caminho, {
      method: corpo ? "POST" : "GET",
      headers: cab,
      body: corpo && JSON.stringify(corpo),
      credentials: "omit",
      cache: "no-store",
    });
  } catch {
    throw new Falha(0, "O servidor não respondeu.");
  }
  const texto = await r.text();
  if (r.ok) return texto;
  let mensagem = texto;
  try {
    const j = JSON.parse(texto);
    mensagem = j.message || j.error || texto;
  } catch { /* não era JSON */ }
  if (r.status === 401) mensagem = "Credencial recusada" + (banco ? " neste banco." : ".");
  throw new Falha(r.status, mensagem || "Erro " + r.status);
}

const numero = (n) => Number(n).toLocaleString("pt-BR");

/** Data e hora no fuso da base, o mesmo em que ela lê as datas das consultas. */
function data(quando) {
  if (quando === null || quando === undefined) return "";
  const local = new Date(new Date(quando).getTime() + Number(document.documentElement.dataset.fuso) * 60000);
  const t = local.toLocaleString("pt-BR", { timeZone: "UTC", dateStyle: "short", timeStyle: "medium" });
  return t.replace(/,? 00:00:00$/, "");
}

function tamanho(b) {
  const u = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  while (b >= 1024 && i < u.length - 1) { b /= 1024; i++; }
  return b.toLocaleString("pt-BR", { maximumFractionDigits: 1 }) + " " + u[i];
}

function caixa(nome, valor, nota, classe = "") {
  return el("div", {}, el("dt", { textContent: nome }), el("dd", { textContent: valor, className: classe }),
    nota ? el("small", { textContent: nota }) : null);
}

async function resumo() {
  const estado = JSON.parse(await pedir("/v1/state"));
  let s = null;
  try {
    s = JSON.parse(await pedir("/stats"));
  } catch (e) {
    if (e.codigo !== 403) throw e; // a credencial lê, mas não é de auditoria
  }
  const nota = estado.state;
  $("base").textContent = [banco, nota.split("\n")[0]].filter(Boolean).join(" · ");
  const total = Number(nota.split("\n")[1]);
  const caixas = [caixa("Registros", numero(total))];
  $("aviso").hidden = true;
  if (s) {
    const v = s.scrub || {};
    let valor = "Sem falhas", detalhe, classe = "bom";
    if (v.failures > 0) {
      [valor, classe] = [numero(v.failures) + " falha(s)", "erro"];
      $("aviso").textContent = "O disco não devolve o que foi gravado: " + v.last_failure;
      $("aviso").hidden = false;
    } else if (!v.enabled) {
      [valor, classe] = ["Desligada", ""];
    }
    if (v.enabled) {
      detalhe = v.last_pass_ms ? "Base relida inteira em " + data(v.last_pass_ms)
        : numero(v.records || 0) + " registros relidos nesta primeira volta";
    }
    caixas.push(caixa("Conferência do disco", valor, detalhe, classe));
    const m = s.storage_metrics || {};
    if (m.available) caixas.push(caixa("Em disco", tamanho((m.hrkl_raw_bytes || 0) + (m.hrkl_packed_bytes || 0))));
    caixas.push(caixa("Módulos opcionais", (s.modules || []).join(", ") || "Nenhum"));
  }
  $("resumo").replaceChildren(...caixas);
}

function conteudo(v) {
  const c = v.content ?? v.text ?? "";
  const t = typeof c === "string" ? c : JSON.stringify(c);
  return t.length > 600 ? t.slice(0, 600) + "…" : t;
}

function tabela(cabecas, linhas) {
  return el("div", { className: "rolar" }, el("table", {},
    el("thead", {}, el("tr", {}, ...cabecas.map((c) => el("th", { textContent: c, scope: "col" })))),
    el("tbody", {}, ...linhas)));
}

function baixar(nome, texto) {
  const url = URL.createObjectURL(new Blob([texto], { type: "application/json" }));
  el("a", { href: url, download: nome }).click();
  setTimeout(() => URL.revokeObjectURL(url), 10000);
}

function botaoDeProva(rotulo, nome, lsns, onde) {
  const b = el("button", { type: "button", className: "ligacao", textContent: rotulo });
  b.onclick = () => ocupar(b, onde, async () => baixar(nome, await pedir("/v1/prove", { lsns })));
  return b;
}

/** Corre `f` com o botão preso, e mostra em `onde` o que correr mal. */
async function ocupar(botao, onde, f) {
  onde.querySelector(":scope > .erro")?.remove();
  botao.disabled = true;
  try {
    await f();
  } catch (e) {
    if (e.codigo === 401) return entrada(e.message);
    if (botao.type === "submit") onde.replaceChildren();
    onde.prepend(el("p", { className: "erro", textContent: e.message, role: "alert" }));
  } finally {
    botao.disabled = false;
  }
}

async function procurar() {
  const doc = $("doc").value.trim();
  if (doc.includes('"')) throw new Falha(400, "O nome do documento não pode ter aspas.");
  let gql = `HISTORY("${doc}")`;
  if ($("valia").value) gql += ` VALID AT "${$("valia").value}"`;
  if ($("sabido").value) gql += ` AS OF TIMESTAMP "${$("sabido").value}"`;
  const h = JSON.parse(await pedir("/v1/query", { gql }));
  const onde = $("versoes");
  if (!h.versions.length) {
    onde.replaceChildren(el("p", { className: "fraco", textContent: "Nenhuma versão com essas datas." }));
    return;
  }
  const linhas = h.versions.map((v) => {
    const de = v.valid_from ? data(v.valid_from) : "", ate = v.valid_to ? data(v.valid_to) : "";
    const validade = de || ate ? (de || "sempre") + " até " + (ate || "hoje") : "Sem prazo";
    return el("tr", {},
      el("td", {}, String(v.version)),
      el("td", {}, v.in_force ? el("span", { className: "etiqueta bom", textContent: "Em vigor" })
        : el("span", { className: "fraco", textContent: "Substituída" })),
      el("td", { textContent: v.kind }),
      el("td", { textContent: data(v.recorded_at) }),
      el("td", { textContent: validade }),
      el("td", { className: "texto", textContent: conteudo(v) }),
      el("td", {}, botaoDeProva("Baixar prova", `prova-${v.lsn}.json`, [v.lsn], onde)));
  });
  const todas = h.versions.map((v) => v.lsn);
  onde.replaceChildren(
    tabela(["Versão", "Situação", "Tipo", "Gravada em", "Vale", "Conteúdo", "Prova"], linhas),
    botaoDeProva("Baixar uma prova só, com todas", `prova-${doc.replace(/[^\w.-]/g, "_")}.json`, todas, onde));
}

async function consultar() {
  const texto = await pedir("/v1/query", { gql: $("gql").value });
  const onde = $("linhas");
  let r;
  try {
    r = JSON.parse(texto);
  } catch {
    r = texto; // o plano do EXPLAIN
  }
  if (!Array.isArray(r) || r.some((l) => l === null || typeof l !== "object")) {
    const t = typeof r === "string" ? r : JSON.stringify(r, null, 2);
    onde.replaceChildren(el("div", { className: "rolar" }, el("pre", { className: "mono", textContent: t })));
    return;
  }
  if (!r.length) {
    onde.replaceChildren(el("p", { className: "fraco", textContent: "Nenhum resultado." }));
    return;
  }
  // `RETURN n` devolve o registro inteiro em `n`; abre-se quando é a única coluna.
  const abertas = r.map((l) => {
    const k = Object.keys(l);
    return k.length === 1 && l[k[0]] && typeof l[k[0]] === "object" && !Array.isArray(l[k[0]]) ? l[k[0]] : l;
  });
  const colunas = [...new Set(abertas.flatMap(Object.keys))];
  const linhas = abertas.map((l) => el("tr", {}, ...colunas.map((c) => {
    const v = l[c];
    const t = v === null || v === undefined ? "" : typeof v === "object" ? JSON.stringify(v) : String(v);
    return el("td", { className: t.length > 40 ? "texto" : "", textContent: t.length > 600 ? t.slice(0, 600) + "…" : t });
  })));
  onde.replaceChildren(tabela(colunas, linhas),
    el("p", { className: "fraco", textContent: numero(r.length) + (r.length === 1 ? " linha" : " linhas") }));
}

function entrada(erro = "") {
  credencial = null;
  $("dentro").hidden = $("sair").hidden = true;
  $("versoes").replaceChildren();
  $("linhas").replaceChildren();
  $("base").textContent = "";
  $("entrar").hidden = false;
  $("entrar-erro").textContent = erro;
  $("credencial").focus();
}

async function abrir() {
  await resumo();
  $("entrar").hidden = true;
  $("credencial").value = "";
  $("dentro").hidden = false;
  $("sair").hidden = !credencial;
}

$("entrar").onsubmit = async (e) => {
  e.preventDefault();
  credencial = $("credencial").value.trim();
  banco = $("banco").value.trim();
  try {
    await abrir();
  } catch (erro) {
    entrada(erro.message);
  }
};
$("sair").onclick = () => entrada();
$("procurar").onsubmit = (e) => {
  e.preventDefault();
  ocupar(e.submitter, $("versoes"), procurar);
};
$("consultar").onsubmit = (e) => {
  e.preventDefault();
  ocupar(e.submitter, $("linhas"), consultar);
};
setInterval(() => {
  if (!$("dentro").hidden && !document.hidden) resumo().catch((e) => e.codigo === 401 && entrada(e.message));
}, 30000);

// Um servidor sem credenciais configuradas abre logo.
abrir().catch((e) => entrada(e.codigo === 401 ? "" : e.message));
