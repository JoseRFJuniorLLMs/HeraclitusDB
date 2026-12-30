# HeraclitusDB — imagem de servidor.
#
#   docker build -t heraclitus .
#   docker run -d --name heraclitus -p 7474:7474 \
#     -v heraclitus-data:/var/lib/heraclitus \
#     -v heraclitus-secrets:/var/lib/heraclitus-secrets heraclitus
#
# Na primeira vez criam-se as credenciais e um certificado autoassinado no
# segundo volume (ver docker/entrypoint.sh); para usar os seus, defina
# HERACLITUS_CREDENTIALS_FILE, HERACLITUS_TLS_CERT e HERACLITUS_TLS_KEY.
#
#   docker exec heraclitus cat /var/lib/heraclitus-secrets/tls/server.crt > ca.crt
#   docker exec heraclitus cat /var/lib/heraclitus-secrets/credentials/writer.token
#
# O REST administrativo fica em loopback dentro do contentor: usa-se com
# `docker exec`, não se publica.
#
# Features: a imagem constrói o conjunto POR OMISSÃO de propósito. `analytics`,
# `tier*` e `gpu` puxam dependências pesadas (DataFusion, arrow/parquet, wgpu) e
# mudam o binário que se qualifica — uma imagem "com tudo" seria um artefacto
# diferente do que a suíte de qualificação assina. Para as ligar, passe
#   --build-arg CARGO_FEATURES="analytics,tier"
# e qualifique essa imagem separadamente.

ARG RUST_VERSION=1.96.0

# ── build ────────────────────────────────────────────────────────────────────
FROM rust:${RUST_VERSION}-bookworm AS build

WORKDIR /src

# O workspace inteiro. Não se faz o truque de copiar só os manifestos para
# cachear dependências: com ~30 crates locais e caminhos relativos entre eles,
# essa optimização exige manter uma lista de COPY sincronizada à mão, e uma
# lista dessas envelhece em silêncio — apanha-se com um build partido meses
# depois. Prefere-se uma build mais lenta a uma cache que mente.
COPY . .

# Vazio = edição de núcleo. `full` = com os módulos opcionais, desligados até a
# configuração os pedir (HERACLITUS_MODULES).
ARG CARGO_FEATURES=""
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    set -eux; \
    cargo build --release --locked -p heraclitus-server --bin heraclitus-server \
      ${CARGO_FEATURES:+--features "$CARGO_FEATURES"}; \
    case " $(echo "$CARGO_FEATURES" | tr ',' ' ') " in \
      *" full "*) cli="--features full" ;; \
      *) cli="" ;; \
    esac; \
    cargo build --release --locked -p heraclitus-cli --bin heraclitus $cli; \
    # A cache de `target` é um mount: os binários TÊM de sair de lá antes de a
    # etapa acabar, senão desaparecem com o mount e o COPY seguinte não os
    # encontra.
    cp target/release/heraclitus-server target/release/heraclitus /usr/local/bin/

# ── runtime ──────────────────────────────────────────────────────────────────
FROM debian:bookworm-slim AS runtime

# `ca-certificates` para o tier na nuvem e para o carimbo RFC3161 falarem TLS;
# `curl` para o HEALTHCHECK abaixo; `openssl` para o certificado autoassinado.
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl openssl \
 && rm -rf /var/lib/apt/lists/* \
 && groupadd --system --gid 10001 heraclitus \
 && useradd --system --uid 10001 --gid heraclitus --home /var/lib/heraclitus heraclitus \
 && mkdir -p /var/lib/heraclitus /var/lib/heraclitus-secrets /var/log/heraclitus \
 && chown -R heraclitus:heraclitus /var/lib/heraclitus /var/lib/heraclitus-secrets /var/log/heraclitus \
 && chmod 700 /var/lib/heraclitus-secrets

COPY --from=build /usr/local/bin/heraclitus-server /usr/local/bin/heraclitus /usr/local/bin/
COPY --chmod=755 docker/entrypoint.sh /usr/local/bin/heraclitus-entrypoint

USER heraclitus:heraclitus
WORKDIR /var/lib/heraclitus

# O log é a verdade e vive aqui. Sem um volume montado neste caminho, o banco
# morre com o contentor.
# As credenciais e a chave TLS vivem à parte dos dados, para uma cópia de uns não
# levar as outras.
VOLUME ["/var/lib/heraclitus", "/var/lib/heraclitus-secrets"]

ENV HERACLITUS_DATA_DIR=/var/lib/heraclitus \
    HERACLITUS_LOG_DIR=/var/log/heraclitus \
    HERACLITUS_GRPC_ADDR=0.0.0.0:7474 \
    HERACLITUS_REST_ADDR=127.0.0.1:7475

# 7474 é o gRPC, a única porta que o banco publica. As do módulo de agentes
# (8080 consola, 4318 OTLP/HTTP, 8787 proxy MCP) só existem na edição completa,
# com o módulo ligado, e escutam em loopback até alguém lhes dar outro endereço:
# ver examples/agent-black-box.
EXPOSE 7474

# `/healthz` e não `/stats`: o `/stats` percorre o manifesto e toma os locks dos
# índices, e uma sonda de saúde nunca deve depender de trabalho pesado. (Ver o
# comentário do `Shared` em crates/heraclitus-server/src/engine.rs sobre o
# checkpoint.) `start-period` generoso porque um arranque a frio replaya a cauda
# do log — com milhões de eventos isso não é instantâneo.
HEALTHCHECK --interval=15s --timeout=5s --start-period=300s --retries=5 \
  CMD curl -fsS http://127.0.0.1:7475/healthz || exit 1

# Sem argumento, o servidor lê a configuração das variáveis HERACLITUS_*.
# Para um TOML, monte-o e passe o caminho: CMD ["/etc/heraclitus/config.toml"].
ENTRYPOINT ["/usr/local/bin/heraclitus-entrypoint"]
