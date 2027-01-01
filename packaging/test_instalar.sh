#!/usr/bin/env bash
# Instala um pacote de verdade, nas duas formas, e confere o que ficou.
#
#   test_instalar.sh PACOTE.tar.gz
#
# Com root e systemd, instala também o serviço (e remove-o no fim): só numa
# máquina descartável, como a da CI, e com DESCARTAVEL=1.
set -euo pipefail
pacote=$(realpath "${1:?pacote .tar.gz}")
aqui=$(cd "$(dirname "$0")" && pwd)
t=$(mktemp -d)
servidor=""
limpar() {
  if [ -n "$servidor" ]; then kill "$servidor" 2>/dev/null || true; fi
  rm -rf -- "$t"
}
trap limpar EXIT
ok() { echo "ok: $*"; }
falha() { echo "FALHOU: $*" >&2; exit 1; }
igual() { [ "$1" = "$2" ] || falha "$3: esperava $2, veio $1"; }
codigo() { curl -s -o /dev/null -w '%{http_code}' "$@" || true; }
esperar() { for _ in $(seq 150); do if [ "$(codigo "$1/healthz")" = 200 ]; then return; fi; sleep 0.2; done; falha "o servidor não respondeu"; }

# ── numa pasta, sem root ─────────────────────────────────────────────────────
p="$t/com espaço"
sh "$aqui/instalar.sh" --arquivo "$pacote" --pasta "$p" --painel >"$t/saida"
grep -q "/painel" "$t/saida" || falha "não disse onde está o painel"
igual "$(stat -c %a "$p")" 700 "modo da pasta"
igual "$(stat -c %a "$p/credentials/admin.token")" 600 "modo do token"
if grep -qF "$(cat "$p/credentials/admin.token")" "$p/heraclitus.toml" "$t/saida"; then falha "o token saiu para fora do seu ficheiro"; fi
sed -i 's/127.0.0.1:7474/127.0.0.1:27474/; s/127.0.0.1:7475/127.0.0.1:27475/' "$p/heraclitus.toml"
url=http://127.0.0.1:27475
iniciar() { HERACLITUS_DATA_DIR=/nao/existe HERACLITUS_REST_ADDR=127.0.0.1:1 "$p/iniciar.sh" >"$t/servidor.log" 2>&1 & servidor=$!; esperar $url; }
parar() { kill "$servidor"; wait "$servidor" 2>/dev/null || true; servidor=""; }
iniciar
cab="authorization: Bearer $(cat "$p/credentials/writer.token")"
igual "$(codigo $url/v1/state)" 401 "sem credencial"
igual "$(codigo -H 'authorization: Bearer errada' $url/v1/state)" 401 "credencial errada"
igual "$(codigo $url/painel)" 200 "painel ligado"
igual "$(codigo -H "$cab" -H 'content-type: application/json' $url/v1/events -d '{"agent_id":"protocolo","kind":"Oficio","content":"segredo do ofício","attrs":{"doc_id":"of-1"}}')" 201 "gravar"
parar
if grep -rqF "segredo do ofício" "$p/data"; then falha "o conteúdo está em claro no disco"; fi
ok "instalação numa pasta: fechada, cifrada e com o painel pedido"

# Outra vez por cima: troca os programas, não toca no resto.
cp -r "$p/credentials" "$p/heraclitus.toml" "$t/"
sh "$aqui/instalar.sh" --arquivo "$pacote" --pasta "$p" >/dev/null
diff -r "$p/credentials" "$t/credentials" && cmp "$p/heraclitus.toml" "$t/heraclitus.toml"
[ -x "$p/bin/heraclitus-server.anterior" ] || falha "não guardou o programa anterior"
iniciar
curl -fsS -H "authorization: Bearer $(cat "$p/credentials/admin.token")" -H 'content-type: application/json' \
  $url/v1/query -d '{"gql":"HISTORY(\"of-1\")"}' | grep -qF "segredo do ofício" || falha "o registro não sobreviveu à atualização"
parar
ok "atualização: dados, credenciais e configuração como estavam"

# O que não presta não deixa nada para trás.
cp "$pacote" "$t/mau.tar.gz"; printf x >>"$t/mau.tar.gz"
sed "s|  .*|  mau.tar.gz|" "$pacote.sha256" >"$t/mau.tar.gz.sha256"
if sh "$aqui/instalar.sh" --arquivo "$t/mau.tar.gz" --pasta "$t/nova" 2>"$t/erro"; then falha "aceitou um pacote adulterado"; fi
grep -q "não confere" "$t/erro"
[ ! -e "$t/nova" ] || falha "deixou uma instalação a meio"
mkdir "$t/ocupada"; touch "$t/ocupada/x"
if sh "$aqui/instalar.sh" --arquivo "$pacote" --pasta "$t/ocupada" 2>/dev/null; then falha "instalou por cima de uma pasta alheia"; fi
ok "pacote adulterado e pasta alheia: recusados"

# ── como serviço ─────────────────────────────────────────────────────────────
if [ "${DESCARTAVEL:-}" != 1 ]; then echo "serviço: não testado (só com DESCARTAVEL=1)"; exit 0; fi
# Uma máquina endurecida, em que o /tmp não deixa rodar programas.
mkdir "$t/noexec"
sudo mount -t tmpfs -o noexec,mode=1777 tmpfs "$t/noexec"
trap 'sudo umount "$t/noexec" 2>/dev/null || true; limpar' EXIT
TMPDIR="$t/noexec" sh "$aqui/instalar.sh" --arquivo "$pacote" --pasta "$t/endurecida" >/dev/null
"$t/endurecida/bin/heraclitus-server" --version >/dev/null || falha "não instalou com o /tmp sem execução"
sudo umount "$t/noexec"
ok "instala com o /tmp que não deixa rodar programas"

url=http://127.0.0.1:7475
sudo sh "$aqui/instalar.sh" --arquivo "$pacote"
esperar $url
igual "$(systemctl show -p User --value heraclitusdb)" heraclitus "utilizador do serviço"
igual "$(codigo $url/painel)" 401 "painel fechado por omissão"
w="authorization: Bearer $(sudo cat /etc/heraclitusdb/credentials/writer.token)"
igual "$(codigo -H "$w" -H 'content-type: application/json' $url/v1/events -d '{"agent_id":"protocolo","kind":"Oficio","content":"x"}')" 201 "gravar no serviço"
if sudo -u heraclitus cat /etc/heraclitusdb/credentials/admin.token 2>/dev/null; then falha "o serviço lê o token de administração"; fi
sudo sh "$aqui/instalar.sh" --arquivo "$pacote" --painel
esperar $url
igual "$(codigo $url/painel)" 200 "painel ligado depois"
sudo sh "$aqui/instalar.sh" --remover
[ ! -e /usr/local/bin/heraclitus-server ] || falha "não removeu os programas"
sudo test -d /var/lib/heraclitusdb/log || falha "removeu os dados"
ok "serviço: instala, atualiza e remove sem perder os dados"
