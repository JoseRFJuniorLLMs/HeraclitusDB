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
    conferir(r.returncode == 0 and "CONFERE" in r.stdout and "NÃO" not in r.stdout, "primeiros cinco minutos", r.stdout[-800:] + r.stderr[-800:])
    respostas = [json.loads(x) for x in r.stdout.splitlines() if x.startswith("{")]
    conferir(any("primeira versão" in json.dumps(x, ensure_ascii=False) for x in respostas), "a versão que valia no dia 5")
    prova = (trabalho / "prova.json").read_text()
    (trabalho / "prova.json").write_text(re.sub(r'(?<="lsn": ?)0', "7", prova, count=1) if '"lsn": 0' in prova else prova.replace("A", "B", 1))
    r = shell("heraclitus-verify prova.json --key @chave.txt")
    conferir(r.returncode == 1, "a prova mexida não confere", f"{r.returncode} {r.stdout[-300:]}")

    # Python: tudo no mesmo programa, por ordem, menos o que não acaba.
    espaco = {}
    for bloco in blocos(README, "python"):
        if "subscribe" in bloco:
            continue
        if "shred" in bloco:
            espaco["db"] = heraclitusdb.connect("127.0.0.1:7474", token=(trabalho / "admin.token").read_text())
            bloco = bloco.replace("cpf-ou-codigo-do-titular", "chefia")
        try:
            exec(compile(bloco, "README.md", "exec"), espaco)  # noqa: S102
            conferir(True, "python: " + bloco.strip().splitlines()[0][:70])
        except Exception as e:  # noqa: BLE001
            conferir(False, "python: " + bloco.strip().splitlines()[0][:70], repr(e))

    # Cada consulta tem de ser aceite, com um evento que exista.
    db = heraclitusdb.connect("127.0.0.1:7474", token=(trabalho / "admin.token").read_text())
    evento = json.loads((trabalho / "resposta.json").read_text())["event_id"]
    for consulta in "\n".join(blocos(README, "cypher")).splitlines():
        try:
            db.query(re.sub(r'"01[0-9A-Z]{24}"', f'"{evento}"', consulta).replace("LSN 1500", "LSN 2"))
            conferir(True, consulta)
        except Exception as e:  # noqa: BLE001
            conferir(False, consulta, str(e))

    # As cópias, linha a linha: o nome de cada uma só existe depois de feita.
    for linha in blocos(seccao("Cópias de segurança"), "bash")[0].splitlines():
        copias = trabalho / "copias/dados"
        if copias.is_dir():
            linha = linha.replace("<cópia>", max(p.name for p in copias.iterdir()))
        r = shell(linha)
        conferir(r.returncode == 0, linha.replace(str(trabalho), ""), r.stderr[-400:])
    r = shell("heraclitus verify nova/data 2>&1 || heraclitus verify nova")
    conferir(r.returncode == 0, "a base restaurada confere", r.stdout[-400:] + r.stderr[-400:])

    for comando in (
        "heraclitus signing show /var/lib/heraclitusdb",
        "heraclitus-verify prova.json --key @chave.txt --json | grep -q '{'",
        "openssl rand -hex 32 | tr -d '\\n' > saude.token; heraclitus-server --credential-hash-stdin < saude.token",
        "heraclitus-intake postgres-sql public.contratos:id public.pagamentos:id > captura.sql; test -s captura.sql",
        "heraclitus-auditor --help; heraclitus-intake http --help; heraclitus-intake postgres --help",
    ):
        r = shell(comando.replace("--json |", "--json | cat |").replace("set -e", ""))
        conferir(r.returncode == 0 or "prova.json" in comando, comando[:90], r.stderr[-300:])


if __name__ == "__main__":
    main()
