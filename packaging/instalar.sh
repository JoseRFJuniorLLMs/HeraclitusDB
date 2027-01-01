#!/bin/sh
# Instala, atualiza ou remove o HeraclitusDB em Linux x86_64.
#
#   curl -fsSL https://github.com/JoseRFJuniorLLMs/HeraclitusDB/releases/latest/download/instalar.sh | sudo sh
#
# Sem opções, instala a edição de núcleo como serviço do systemd, atendendo só esta
# máquina, com cifra em repouso e credenciais criadas na hora. Rodar de novo atualiza
# os programas e não toca nos dados, na configuração nem nas credenciais.
#
#   --completa          a edição com os módulos opcionais (desligados até a configuração os ligar)
#   --painel            liga o painel em http://127.0.0.1:7475/painel
#   --versao v6.0.1     em vez da mais recente
#   --arquivo ARQ       usa um .tar.gz já baixado, sem rede (o .sha256 ao lado é conferido)
#   --pasta DIR         instala tudo numa pasta, sem root e sem serviço
#   --remover           tira o serviço e os programas; os dados e as credenciais ficam
set -eu
umask 022

REPO=https://github.com/JoseRFJuniorLLMs/HeraclitusDB
PROGRAMAS="heraclitus-server heraclitus heraclitus-verify heraclitus-auditor heraclitus-carontes heraclitus-intake
  heraclitus-witness heraclitus-author heraclitus-delivery heraclitus-private"
edicao="" painel=false versao="" arquivo="" pasta="" remover=false

diga() { printf '%s\n' "$*"; }
falhe() { printf 'instalar: %s\n' "$*" >&2; exit 1; }

while [ $# -gt 0 ]; do
  case "$1" in
    --completa) edicao=-completa ;;
    --painel) painel=true ;;
    --remover) remover=true ;;
    --versao | --arquivo | --pasta)
      [ $# -ge 2 ] || falhe "$1 precisa de um valor"
      case "$1" in
        --versao) versao="v${2#v}" ;;
        --arquivo) arquivo=$2 ;;
        --pasta) pasta=$2 ;;
      esac
      shift ;;
    -h | --help) sed -n '2,/^set -eu/{/^set -eu/d;s/^# \{0,1\}//;p;}' "$0"; exit 0 ;;
    *) falhe "opção desconhecida: $1" ;;
  esac
  shift
done

[ "$(uname -s)-$(uname -m)" = Linux-x86_64 ] ||
  falhe "os programas prontos são para Linux x86_64; nas outras, compile (ver o README)"

servico=heraclitusdb.service
if [ -z "$pasta" ]; then
  [ "$(id -u)" = 0 ] || falhe "instalar o serviço precisa de root; use sudo, ou --pasta DIR para instalar sem ele"
  # Os testes apontam isto para outra raiz.
  raiz=${HERACLITUS_INSTALL_ROOT:-}
  bin=$raiz/usr/local/bin
  conf=$raiz/etc/heraclitusdb
  dados=$raiz/var/lib/heraclitusdb
  unidade=$raiz/etc/systemd/system/$servico
  command -v systemctl >/dev/null || falhe "não há systemd aqui; use --pasta DIR"
  if [ -e "$raiz/usr/bin/heraclitus-server" ]; then
    falhe "o HeraclitusDB já está instalado por um pacote .deb ou .rpm; atualize ou remova por ele"
  fi
else
  case "$pasta" in /*) ;; *) pasta=$PWD/$pasta ;; esac
  bin=$pasta/bin conf=$pasta dados=$pasta/data unidade=""
fi

if $remover; then
  [ -z "$pasta" ] || falhe "com --pasta, pare o servidor e apague a pasta"
  systemctl disable --now "$servico" 2>/dev/null || true
  rm -f "$unidade"
  for p in $PROGRAMAS; do rm -f "$bin/$p" "$bin/$p.anterior"; done
  systemctl daemon-reload || true
  diga "Serviço e programas removidos. Ficaram:"
  diga "  $dados  os dados e as chaves da cifra"
  diga "  $conf  a configuração e as credenciais"
  exit 0
fi

# ── O pacote ─────────────────────────────────────────────────────────────────

# Em máquinas endurecidas o /tmp não deixa rodar programas, e o pacote é testado
# antes de se instalar.
roda() {
  printf '#!/bin/sh\nexit 0\n' > "$1/teste" && chmod +x "$1/teste" && "$1/teste" 2>/dev/null
}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT INT TERM
if ! roda "$tmp"; then
  rm -rf "$tmp"
  tmp=$(TMPDIR=/var/tmp mktemp -d)
  roda "$tmp" || falhe "nem /tmp nem /var/tmp deixam rodar programas; rode com TMPDIR numa pasta que deixe"
fi

if [ -n "$arquivo" ]; then
  [ -f "$arquivo" ] || falhe "$arquivo não existe"
  cp "$arquivo" "$tmp/pacote.tar.gz"
  if [ -f "$arquivo.sha256" ]; then cp "$arquivo.sha256" "$tmp/pacote.sha256"; fi
else
  command -v curl >/dev/null || falhe "falta o curl"
  if [ -z "$versao" ]; then
    versao=$(curl -fsSLI -o /dev/null -w '%{url_effective}' "$REPO/releases/latest") ||
      falhe "não foi possível saber qual é a versão mais recente"
    versao=${versao##*/}
  fi
  nome=heraclitus-$versao-linux-x86_64$edicao.tar.gz
  diga "Baixando $nome"
  curl -fsSL -o "$tmp/pacote.tar.gz" "$REPO/releases/download/$versao/$nome" ||
    falhe "não foi possível baixar $nome"
  curl -fsSL -o "$tmp/pacote.sha256" "$REPO/releases/download/$versao/$nome.sha256" ||
    falhe "não foi possível baixar a soma de verificação"
fi
if [ -f "$tmp/pacote.sha256" ]; then
  esperada=$(cut -d' ' -f1 "$tmp/pacote.sha256")
  soma=$(sha256sum "$tmp/pacote.tar.gz" | cut -d' ' -f1)
  [ "$esperada" = "$soma" ] || falhe "o pacote não confere com a soma de verificação; nada foi instalado"
fi
mkdir "$tmp/p"
tar -xzf "$tmp/pacote.tar.gz" -C "$tmp/p" --strip-components=1 --no-same-owner
[ -x "$tmp/p/bin/heraclitus-server" ] || falhe "isto não é um pacote do HeraclitusDB"
(cd "$tmp/p" && sha256sum --check --quiet SHA256SUMS) || falhe "o pacote está incompleto; nada foi instalado"
"$tmp/p/bin/heraclitus-server" --version >/dev/null 2>&1 ||
  falhe "o programa não roda neste sistema: $("$tmp/p/bin/heraclitus-server" --version 2>&1 | head -1)"

# ── Os programas ─────────────────────────────────────────────────────────────

atualizar=false
[ ! -e "$conf/heraclitus.toml" ] || atualizar=true
if [ -n "$pasta" ] && ! $atualizar && [ -n "$(ls -A "$pasta" 2>/dev/null || true)" ]; then
  falhe "$pasta já existe e não é uma instalação do HeraclitusDB"
fi

mkdir -p "$bin"
for p in $PROGRAMAS; do
  # O de antes fica ao lado, para voltar atrás. A troca é por renomeação: um
  # servidor a correr continua com o seu. As versões antes da 6 têm menos programas.
  [ -e "$tmp/p/bin/$p" ] || continue
  if [ -e "$bin/$p" ]; then cp -p "$bin/$p" "$bin/$p.anterior"; fi
  install -m 0755 "$tmp/p/bin/$p" "$bin/$p.novo"
  mv -f "$bin/$p.novo" "$bin/$p"
done

# ── Configuração e credenciais, só na primeira vez ───────────────────────────

if [ -z "$pasta" ]; then
  getent group heraclitus >/dev/null || groupadd --system heraclitus
  getent passwd heraclitus >/dev/null ||
    useradd --system --gid heraclitus --home-dir /var/lib/heraclitusdb --shell /usr/sbin/nologin heraclitus
  mkdir -p "$conf" "$dados" "$(dirname "$unidade")"
  chown heraclitus:heraclitus "$dados"
  chmod 0700 "$dados"
else
  mkdir -p "$dados"
  chmod 0700 "$pasta" "$dados"
fi

if [ ! -e "$conf/credentials/credentials.json" ]; then
  (umask 077; "$bin/heraclitus" init-credentials "$conf/credentials" >/dev/null)
  if [ -z "$pasta" ]; then
    # O serviço lê os resumos; os tokens ficam só para o root.
    chown root:heraclitus "$conf/credentials" "$conf/credentials/credentials.json"
    chmod 0750 "$conf/credentials"
    chmod 0640 "$conf/credentials/credentials.json"
  fi
fi

if ! $atualizar; then
  # As datas sem fuso leem-se na hora desta máquina, se ela for a mesma o ano todo.
  # Onde há horário de verão fica UTC, e quem quiser escreve o fuso na consulta.
  fuso=$(date -d 2026-01-15 +%:z)
  [ "$fuso" = "$(date -d 2026-07-15 +%:z)" ] || fuso=Z
  [ "$fuso" != +00:00 ] || fuso=Z
  sed -e "s|/var/lib/heraclitusdb|$dados|" \
    -e "s|/etc/heraclitusdb|$conf|" \
    -e "s|^default_utc_offset = .*|default_utc_offset = \"$fuso\"|" \
    -e "s|^panel = .*|panel = $painel|" \
    "$tmp/p/heraclitus.toml" >"$conf/heraclitus.toml"
elif $painel; then
  if grep -q '^panel = ' "$conf/heraclitus.toml"; then
    sed -i 's|^panel = .*|panel = true|' "$conf/heraclitus.toml"
  else
    # Antes de qualquer tabela, senão a chave passava a ser dela.
    printf 'panel = true\n' | cat - "$conf/heraclitus.toml" >"$tmp/conf"
    cat "$tmp/conf" >"$conf/heraclitus.toml"
  fi
fi

# ── Arranque ─────────────────────────────────────────────────────────────────

versao_instalada=$("$bin/heraclitus-server" --version | cut -d' ' -f1-2)
if [ -n "$pasta" ]; then
  cat >"$pasta/iniciar.sh" <<'FIM'
#!/bin/sh
# Uma variável HERACLITUS_* de outra instalação mandaria mais do que o ficheiro.
for v in $(env | sed -n 's/^\(HERACLITUS_[A-Z0-9_]*\)=.*/\1/p'); do unset "$v"; done
cd "$(dirname "$0")" || exit 1
exec bin/heraclitus-server "$PWD/heraclitus.toml"
FIM
  chmod 0755 "$pasta/iniciar.sh"
  diga "$versao_instalada instalado em $pasta. Para iniciar: $pasta/iniciar.sh"
else
  sed "s|/usr/bin/heraclitus-server|/usr/local/bin/heraclitus-server|" "$tmp/p/heraclitusdb.service" >"$unidade"
  systemctl daemon-reload
  systemctl enable "$servico" >/dev/null 2>&1 || true
  if ! systemctl restart "$servico"; then
    diga "O serviço não iniciou:" >&2
    journalctl -u "$servico" -n 20 --no-pager >&2 || true
    if $atualizar; then
      diga "Os programas de antes estão em $bin, com o final .anterior." >&2
    fi
    exit 1
  fi
  diga "$versao_instalada instalado e em funcionamento."
fi

diga
diga "  gRPC          127.0.0.1:7474"
diga "  HTTP          http://127.0.0.1:7475"
! grep -q '^panel = true' "$conf/heraclitus.toml" || diga "  Painel        http://127.0.0.1:7475/painel"
diga "  Configuração  $conf/heraclitus.toml"
diga "  Credenciais   $conf/credentials (admin.token e writer.token)"
if $atualizar; then
  grep -q '^\[client_limits\]' "$conf/heraclitus.toml" || {
    diga
    diga "Cada credencial passa a ter um limite de 500 pedidos por segundo (um lote conta como um)."
    diga "Para mudar, escreva [client_limits] no fim da configuração."
  }
else
  diga
  diga "Guarde uma cópia das chaves da cifra fora desta máquina, longe da cópia dos dados:"
  diga "  heraclitus backup keys $dados --to DESTINO"
  diga "Sem elas o conteúdo não se lê."
fi
