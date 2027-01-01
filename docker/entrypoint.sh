#!/bin/sh
# Prepara o que o servidor exige para atender fora do contentor e arranca-o.
#
# Dentro de um contentor o gRPC tem de escutar em 0.0.0.0, e o servidor recusa
# isso sem TLS e sem credenciais. Se quem instala não as trouxer, geram-se aqui
# na primeira vez, num volume só delas, e aproveitam-se nas seguintes. Nada disto
# corre quando as variáveis HERACLITUS_TLS_* e HERACLITUS_CREDENTIALS_FILE já
# vêm definidas.
set -eu

segredos="${HERACLITUS_SECRETS_DIR:-/var/lib/heraclitus-secrets}"
umask 077

if [ -z "${HERACLITUS_CREDENTIALS_FILE:-}" ] && [ -z "${HERACLITUS_AUTH_TOKEN:-}" ]; then
  if [ ! -f "$segredos/credentials/credentials.json" ]; then
    # Uma criação interrompida deixa a pasta a meio; num volume novo não há
    # nada nela que alguém já esteja a usar.
    rm -rf "$segredos/credentials.novo"
    heraclitus init-credentials "$segredos/credentials.novo" >/dev/null
    mv "$segredos/credentials.novo" "$segredos/credentials"
    echo "heraclitus: credenciais criadas em $segredos/credentials (admin.token e writer.token)"
  fi
  export HERACLITUS_CREDENTIALS_FILE="$segredos/credentials/credentials.json"
fi

if [ -z "${HERACLITUS_TLS_CERT:-}" ] && [ -z "${HERACLITUS_TLS_KEY:-}" ]; then
  if [ ! -f "$segredos/tls/server.crt" ]; then
    # Nomes por que os clientes chamam o servidor; acrescente os seus em
    # HERACLITUS_TLS_NAMES, separados por vírgula ("bd.interno,10.0.0.5").
    nomes="DNS:localhost,DNS:heraclitus,DNS:$(hostname),IP:127.0.0.1"
    antigo="$IFS"; IFS=,
    for n in ${HERACLITUS_TLS_NAMES:-}; do
      case "$n" in
        "") ;;
        *:* | *[!0-9.]*) case "$n" in *:*) nomes="$nomes,IP:$n" ;; *) nomes="$nomes,DNS:$n" ;; esac ;;
        *) nomes="$nomes,IP:$n" ;;
      esac
    done
    IFS="$antigo"
    rm -rf "$segredos/tls.novo"
    mkdir -p "$segredos/tls.novo"
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
      -days 3650 -subj "/CN=heraclitus" -addext "subjectAltName=$nomes" \
      -addext "basicConstraints=critical,CA:FALSE" \
      -keyout "$segredos/tls.novo/server.key" -out "$segredos/tls.novo/server.crt" 2>/dev/null
    chmod 644 "$segredos/tls.novo/server.crt"
    mv "$segredos/tls.novo" "$segredos/tls"
    echo "heraclitus: certificado autoassinado criado em $segredos/tls/server.crt; copie-o para os clientes, ou use o seu em HERACLITUS_TLS_CERT e HERACLITUS_TLS_KEY"
  fi
  export HERACLITUS_TLS_CERT="$segredos/tls/server.crt"
  export HERACLITUS_TLS_KEY="$segredos/tls/server.key"
fi

exec heraclitus-server "$@"
