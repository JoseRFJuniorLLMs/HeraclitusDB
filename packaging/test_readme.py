#!/usr/bin/env python3
"""Corre os comandos do README contra um pacote acabado de montar.

    test_readme.py PACOTE.tar.gz

Precisa das portas 7474 e 7475 livres e do SDK (`pip install ./sdk/python`). Os
caminhos do README são os da instalação como serviço; aqui apontam para uma pasta.
"""

import json
import os
import re
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

import heraclitusdb

AQUI = Path(__file__).resolve().parent
README = (AQUI.parent / "README.md").read_text(encoding="utf-8")
FALHAS = []


def conferir(certo, o_que, pormenor=""):
    print("ok:" if certo else "FALHOU:", o_que, "" if certo else pormenor)
    if not certo:
        FALHAS.append(o_que)


def seccao(titulo):
    """O texto de uma secção `##` ou `###`, com as subsecções."""
    nivel = "#" * (3 if f"\n### {titulo}\n" in README else 2)
    resto = README.split(f"\n{nivel} {titulo}\n", 1)[1]
    return re.split(r"\n#{2,%d} " % len(nivel), resto, maxsplit=1)[0]


def blocos(texto, lingua):
    return re.findall(rf"^```{lingua}\n(.*?)^```", texto, re.M | re.S)


def main():
    pacote = Path(sys.argv[1]).resolve()
    with tempfile.TemporaryDirectory() as t:
        base, trabalho = Path(t, "inst"), Path(t, "trabalho")
        trabalho.mkdir()
        subprocess.run(
            ["sh", AQUI / "instalar.sh", "--arquivo", pacote, "--pasta", base],
            check=True,
            stdout=subprocess.DEVNULL,
        )
        servidor = subprocess.Popen(
            [base / "iniciar.sh"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        )
        try:
            for _ in range(100):
                try:
                    urllib.request.urlopen("http://127.0.0.1:7475/healthz", timeout=1)
                    break
                except (urllib.error.URLError, OSError):
                    time.sleep(0.2)
            correr(base, trabalho)
        finally:
            servidor.kill()
            servidor.wait()
    if FALHAS:
        raise SystemExit(f"{len(FALHAS)} comando(s) do README não funcionam")


def correr(base, trabalho):
    trocas = {
        "sudo ": "",
        "/etc/heraclitusdb": str(base),
        "/var/lib/heraclitusdb": str(base / "data"),
        "/copias/": f"{trabalho}/copias/",
        "/cofre/": f"{trabalho}/cofre/",
        "/nova/pasta": f"{trabalho}/nova",
    }
    ambiente = {**os.environ, "PATH": f"{base / 'bin'}:{os.environ['PATH']}"}

    def shell(comando):
        for de, para in trocas.items():
            comando = comando.replace(de, para)
        return subprocess.run(
            ["bash", "-euo", "pipefail", "-c", comando],
            cwd=trabalho,
            env=ambiente,
            capture_output=True,
            text=True,
            timeout=120,
        )

    os.chdir(trabalho)
    for nome in ("writer", "admin"):
        (trabalho / f"{nome}.token").write_text((base / f"credentials/{nome}.token").read_text())

    # Os cinco minutos, de seguida, como quem os copia.
    r = shell("\n".join(blocos(seccao("Primeiros cinco minutos"), "bash")))
    conferir(
        r.returncode == 0 and "CONFERE" in r.stdout and "NÃO" not in r.stdout,
        "primeiros cinco minutos",
        r.stdout[-800:] + r.stderr[-800:],
    )
    respostas = [json.loads(x) for x in r.stdout.splitlines() if x.startswith("{")]
    conferir(
        any("primeira versão" in json.dumps(x, ensure_ascii=False) for x in respostas),
        "a versão que valia no dia 5",
    )
    prova = (trabalho / "prova.json").read_text()
    (trabalho / "prova.json").write_text(prova.replace("A", "B", 1))
    r = shell("heraclitus-verify prova.json --key @chave.txt --json")
    conferir(r.returncode == 1, "a prova mexida não confere", f"{r.returncode} {r.stdout[-300:]}")

    # Python: tudo no mesmo programa, por ordem, menos o que não acaba.
    espaco = {}
    for bloco in blocos(README, "python"):
        if "subscribe" in bloco:
            continue
        if "pseudonimos.segredo" in bloco:
            (trabalho / "pseudonimos.segredo").write_text("s" * 40)
        if "shred" in bloco:
            espaco["db"] = heraclitusdb.connect(
                "127.0.0.1:7474", token=(trabalho / "admin.token").read_text()
            )
        try:
            exec(compile(bloco, "README.md", "exec"), espaco)  # noqa: S102
            conferir(True, "python: " + bloco.strip().splitlines()[0][:70])
        except Exception as e:  # noqa: BLE001
            conferir(False, "python: " + bloco.strip().splitlines()[0][:70], repr(e))

    # Cada consulta tem de ser aceite, com um evento que exista.
    db = heraclitusdb.connect("127.0.0.1:7474", token=(trabalho / "admin.token").read_text())
    evento = json.loads((trabalho / "resposta.json").read_text())["event_id"]
    for consulta in filter(None, "\n".join(blocos(README, "cypher")).splitlines()):
        try:
            db.query(
                re.sub(r'"01[0-9A-Z]{24}"', f'"{evento}"', consulta).replace("LSN 1500", "LSN 2")
            )
            conferir(True, consulta)
        except Exception as e:  # noqa: BLE001
            conferir(False, consulta, str(e))

    r = subprocess.run(
        [sys.executable, AQUI.parent / "examples/data-platform/tour.py"],
        env={**ambiente, "HERACLITUS_TOKEN_FILE": str(trabalho / "admin.token")},
        capture_output=True,
        text=True,
        timeout=120,
    )
    conferir(
        r.returncode == 0 and "falhou" not in r.stdout, "o passeio de exemplo", r.stdout + r.stderr
    )

    # Bancos, utilizadores e prazos: o banco primeiro, que os utilizadores entram nele.
    bancos, usuarios, prazos = (
        blocos(seccao(s), "bash")[0].splitlines()
        for s in ("Um banco por órgão", "Quem pode o quê", "Prazo de guarda")
    )
    for linha in bancos[:1] + usuarios + bancos[1:] + prazos:
        r = shell(linha)
        conferir(r.returncode == 0, linha, r.stdout[-300:] + r.stderr[-300:])

    (trabalho / "laudo.pdf").write_bytes(os.urandom(9_000_000))
    enviar, buscar = blocos(seccao("Arquivos grandes"), "bash")[0].splitlines()
    r = shell(enviar)
    conferir(r.returncode == 0, enviar, r.stderr[-300:])
    r = shell(buscar.replace("get 42", "get " + re.search(r"\d+", r.stdout + "0").group()))
    conferir(
        r.returncode == 0
        and (trabalho / "copia.pdf").read_bytes() == (trabalho / "laudo.pdf").read_bytes(),
        buscar,
        r.stderr[-300:],
    )

    # As cópias, linha a linha: o nome de cada uma só existe depois de feita.
    for linha in blocos(seccao("Cópias de segurança"), "bash")[0].replace("\\\n", "").splitlines():
        for marca, pasta in (("<cópia>", "copias/dados"), ("<chaves>", "cofre/chaves")):
            if (trabalho / pasta).is_dir():
                linha = linha.replace(marca, max(p.name for p in (trabalho / pasta).iterdir()))
        r = shell(linha)
        conferir(r.returncode == 0, linha.replace(str(trabalho), ""), r.stderr[-400:])
    r = shell("heraclitus verify nova")
    conferir(r.returncode == 0, "a base restaurada confere", r.stdout[-400:] + r.stderr[-400:])

    r = shell(blocos(seccao("Dados que nem o servidor lê"), "bash")[0])
    conferir(
        r.returncode == 0 and "Pagamento da obra da escola" in r.stdout,
        "cifrar antes de enviar, e procurar",
        r.stdout[-300:] + r.stderr[-300:],
    )

    # Destes precisam de outra máquina ou de outro sistema: confere-se que cada opção
    # escrita no README existe.
    for titulo in (
        "Testemunhas de outra instituição",
        "Assinatura de quem envia",
        "Entregar a outros sistemas",
    ):
        for linha in "\n".join(blocos(seccao(titulo), "bash")).replace("\\\n", "").splitlines():
            programa, *resto = linha.split("#")[0].split()
            sub = [resto[0]] if not resto[0].endswith(".json") else []
            ajuda = shell(" ".join([programa, *sub, "--help"]))
            faltam = [o for o in resto if o.startswith("--") and o not in ajuda.stdout]
            conferir(ajuda.returncode == 0 and not faltam, " ".join([programa, *sub]), str(faltam))

    for comando in (
        "heraclitus signing show /var/lib/heraclitusdb",
        "heraclitus repair nova",
        "openssl rand -hex 32 | tr -d '\\n' > saude.token; heraclitus-server --credential-hash-stdin < saude.token",
        "heraclitus-carontes postgres-sql public.contratos:id public.pagamentos:id > captura.sql; test -s captura.sql",
        "heraclitus-auditor --help; heraclitus-carontes http --help; heraclitus-carontes postgres --help",
    ):
        r = shell(comando)
        conferir(r.returncode == 0, comando[:90], r.stderr[-300:])


if __name__ == "__main__":
    main()
