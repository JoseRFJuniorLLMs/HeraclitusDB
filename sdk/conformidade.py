#!/usr/bin/env python3
"""Sobe um servidor de verdade e corre nele o mesmo roteiro com cada cliente.

    python3 sdk/conformidade.py            # os que tiverem ferramentas nesta máquina
    python3 sdk/conformidade.py node go    # só estes

Usa `target/{release,debug}/heraclitus-server` e `heraclitus`, já compilados.
"""

import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent
CLIENTES = {
    "node": ("node", ["node", "--test"]),
    "go": ("go", ["go", "test", "-count=1", "./..."]),
    "java": ("javac", ["sh", "conformidade.sh"]),
    "python": ("pytest", ["pytest", "-q"]),
    "dotnet": ("dotnet", ["dotnet", "run", "--project", "test"]),
}


def executavel(nome):
    for perfil in ("release", "debug"):
        p = RAIZ / "target" / perfil / (nome + (".exe" if os.name == "nt" else ""))
        if p.exists():
            return str(p)
    sys.exit(f"falta compilar o {nome}: cargo build --release -p heraclitus-server -p heraclitus-cli")


def porto():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def main():
    pedidos = sys.argv[1:] or [c for c, (f, _) in CLIENTES.items() if shutil.which(f)]
    with tempfile.TemporaryDirectory() as t:
        t = Path(t)
        subprocess.run(
            [executavel("heraclitus"), "init-credentials", str(t / "cred")],
            check=True,
            stdout=subprocess.DEVNULL,
        )
        grpc, rest = porto(), porto()
        config = t / "config.toml"
        config.write_text(
            "\n".join(
                [
                    f"data_dir = {json.dumps(str(t / 'dados'))}",
                    f'grpc_addr = "127.0.0.1:{grpc}"',
                    f'rest_addr = "127.0.0.1:{rest}"',
                    f"credentials_file = {json.dumps(str(t / 'cred' / 'credentials.json'))}",
                ]
            )
        )
        token = (t / "cred" / "admin.token").read_text().strip()
        registo = open(t / "servidor.log", "w+")
        servidor = subprocess.Popen(
            [executavel("heraclitus-server"), str(config)], stdout=registo, stderr=registo
        )
        url = f"http://127.0.0.1:{rest}"
        try:
            for _ in range(200):
                try:
                    urllib.request.urlopen(url + "/healthz", timeout=1)
                    break
                except OSError:
                    if servidor.poll() is not None:
                        break
                    time.sleep(0.1)
            else:
                servidor.kill()
            if servidor.poll() is not None:
                registo.seek(0)
                sys.exit("o servidor não subiu:\n" + registo.read()[-3000:])
            ambiente = {**os.environ, "HERACLITUS_URL": url, "HERACLITUS_TOKEN": token}
            ambiente["HERACLITUS_TEST_ADDR"] = f"127.0.0.1:{grpc}"
            falharam = []
            for c in pedidos:
                print(f"── {c}", flush=True)
                r = subprocess.run(CLIENTES[c][1], check=False, cwd=RAIZ / "sdk" / c, env=ambiente)
                if r.returncode:
                    falharam.append(c)
        finally:
            servidor.terminate()
            servidor.wait(40)
    sys.exit(f"falharam: {', '.join(falharam)}" if falharam else 0)


if __name__ == "__main__":
    main()
