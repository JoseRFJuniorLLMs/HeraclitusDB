# SPDX-License-Identifier: Apache-2.0
# Desenvolvedor: Jose R F Junior
# web2ajax@gmail.com

"""Cliente Python amigável para o HeraclitusDB (gRPC).

Exemplo:

    import heraclitusdb
    db = heraclitusdb.connect("127.0.0.1:7474")

    db.append("Observation", "empresa X trocou de sócio", attrs={"caso": "1"})
    rows = db.query('MATCH (n) RETURN n LIMIT 10')
    df   = db.query_df('MATCH (n) RETURN n LIMIT 100')      # -> pandas.DataFrame
    past = db.query('MATCH (n) RETURN n', as_of=1000)        # viagem no tempo
    antes = db.history("of-12", as_of="2026-03-10")          # versões de um documento
    print(db.verify())                                       # escudo Merkle
"""

import datetime
import hashlib
import hmac
import itertools
import json
import os
import random
import re
import time
import uuid

import grpc

from . import heraclitus_pb2 as pb
from . import heraclitus_pb2_grpc as rpc


class HeraclitusError(RuntimeError):
    """Erro de comunicação/execução com o HeraclitusDB.

    `code` é o nome do estado gRPC ("UNAVAILABLE", "ALREADY_EXISTS", ...), ou None
    se o erro não veio do servidor. `retryable` diz se repetir o MESMO pedido faz
    sentido; num `append`, só é seguro com `idempotency_key`.
    """

    def __init__(self, message, *, code=None):
        super().__init__(message)
        self.code = code

    @property
    def condition_failed(self):
        """Uma gravação com `expect` encontrou outra coisa: leia de novo e decida."""
        return self.code == "FAILED_PRECONDITION"

    @property
    def retryable(self):
        return self.code in ("UNAVAILABLE", "DEADLINE_EXCEEDED", "RESOURCE_EXHAUSTED", "ABORTED")


def _erro(operacao, e):
    code = getattr(e, "code", None)
    code = code() if callable(code) else code
    nome = getattr(code, "name", None)
    detalhe = e.details() if callable(getattr(e, "details", None)) else str(e)
    prefixo = f" [{nome}]" if nome else ""
    return HeraclitusError(f"{operacao} falhou{prefixo}: {detalhe}", code=nome)


def _quanto_esperar(e, tentativa):
    """Segundos até repetir, se foi o limite de pedidos a recusar; senão None.

    Um pedido recusado assim não chegou a correr: repeti-lo é seguro, mesmo sem
    `idempotency_key`. Só esse limite manda `retry-after-ms`.
    """
    metadados = e.trailing_metadata() if callable(getattr(e, "trailing_metadata", None)) else ()
    ms = next((v for k, v in metadados or () if k == "retry-after-ms"), None)
    if ms is None:
        return None
    return max(int(ms), 50 << min(tentativa, 4)) / 1000 * (1 + random.random())


class _ComEspera:
    """O stub gRPC, que espera e repete o que passou do limite de pedidos, até ao prazo."""

    def __init__(self, stub):
        self._stub = stub

    def __getattr__(self, nome):
        chamar = getattr(self._stub, nome)
        if nome in ("Subscribe", "ReadFile"):
            return chamar  # um stream só falha ao ler-se: trata-o quem o lê

        def repetir(pedido, *, timeout=None, **resto):
            inicio = time.monotonic()
            for tentativa in itertools.count():
                try:
                    return chamar(pedido, timeout=timeout, **resto)
                except grpc.RpcError as e:
                    espera = _quanto_esperar(e, tentativa)
                    passou = time.monotonic() - inicio
                    if espera is None or (timeout is not None and passou + espera > timeout):
                        raise
                time.sleep(espera)

        return repetir


def _loads(text):
    """JSON → objeto; se não for JSON (ex.: plano do EXPLAIN), devolve o texto."""
    try:
        return json.loads(text)
    except (json.JSONDecodeError, TypeError):
        return text


#: Em `append(expect=...)`: "este documento ainda não existe".
NEW = object()


def _instante(valor):
    """Uma data, uma data com hora, um texto ISO 8601 ou milissegundos desde 1970."""
    if valor is None or valor == "":
        return ""
    if isinstance(valor, (datetime.date, datetime.datetime)):
        return valor.isoformat()
    return str(valor)


def _pedido(
    kind,
    content,
    *,
    agent_id="",
    session_id="",
    attrs=None,
    parents=None,
    hyp=None,
    sph=None,
    euc=None,
    idempotency_key="",
    valid_from=None,
    valid_to=None,
    expect=None,
    receipt=False,
):
    if isinstance(content, str):
        content = content.encode("utf-8")
    req = pb.AppendRequest(
        agent_id=agent_id,
        session_id=session_id,
        kind=kind,
        content=content,
        attrs={str(k): str(v) for k, v in (attrs or {}).items()},
        parents=list(parents or []),
        hyp=list(hyp or []),
        sph=list(sph or []),
        euc=list(euc or []),
        idempotency_key=str(idempotency_key or ""),
        valid_from=_instante(valid_from),
        valid_to=_instante(valid_to),
        receipt=bool(receipt),
    )
    if expect is not None:
        if isinstance(expect, dict):
            attr, valor, ultimo = expect.get("attr", ""), expect["value"], expect["last_lsn"]
        else:
            attr, (valor, ultimo) = "", expect
        req.expect.attr = attr
        req.expect.value = str(valor)
        if ultimo is not NEW:
            req.expect.last_lsn = int(ultimo)
    return req


def _texto(valor):
    """Um literal da linguagem de consulta. Ela não tem maneira de escapar aspas."""
    valor = str(valor)
    if '"' in valor:
        raise ValueError(f"aspas não são aceites aqui: {valor!r}")
    return f'"{valor}"'


def _tempo(valor):
    if isinstance(valor, int):
        return str(valor)
    return _texto(_instante(valor))


def _ponto(valor):
    """Um inteiro é um LSN; o resto, uma data."""
    return f"LSN {valor}" if isinstance(valor, int) else f"TIMESTAMP {_tempo(valor)}"


def _encher(f, n=4 << 20):
    """Uma parte inteira, mesmo que o ficheiro a dê aos poucos."""
    partes, falta = [], n
    while falta and (b := f.read(falta)):
        partes.append(b)
        falta -= len(b)
    return b"".join(partes)


def _resultado(r):
    d = {"lsn": r.lsn, "deduplicated": r.deduplicated, "event_id": r.event_id}
    if r.receipt:
        d["receipt"] = r.receipt
    return d


class Client:
    """Conexão a um servidor HeraclitusDB."""

    def __init__(
        self,
        addr="127.0.0.1:7474",
        *,
        tls=None,
        root_certificates=None,
        private_key=None,
        certificate_chain=None,
        server_name=None,
        max_message_mb=256,
        token=None,
        timeout=30.0,
        database=None,
    ):
        # Quem entrega um certificado quer TLS. Com `tls=False` por omissão ele
        # era ignorado e o token seguia em claro, sem aviso.
        com_certificado = any((root_certificates, private_key, certificate_chain))
        if tls is None:
            tls = com_certificado
        elif not tls and com_certificado:
            raise ValueError("certificados indicados com tls=False: a ligação iria em claro")
        self.addr = addr
        self.timeout = float(timeout) if timeout is not None else None
        # Quando o servidor exige autenticação (config.auth_token), enviamos
        # `authorization: Bearer <token>` em cada chamada. O token pode vir do
        # argumento ou, por omissão, da env HERACLITUS_TOKEN — assim todos os
        # clientes (memória, console, MCP, ETLs) ficam autenticados de uma vez.
        # Sem token -> lista vazia (sem auth, compatível com servidor aberto).
        if token is None:
            token = os.environ.get("HERACLITUS_TOKEN")
        if token is None:
            token_file = os.environ.get("HERACLITUS_TOKEN_FILE")
            if token_file:
                try:
                    with open(token_file, encoding="ascii") as handle:
                        token = handle.read().strip()
                except OSError as exc:
                    raise ValueError(f"não foi possível ler HERACLITUS_TOKEN_FILE: {exc}") from exc
                if not token:
                    raise ValueError("HERACLITUS_TOKEN_FILE está vazio")
        self._md = [("authorization", f"Bearer {token}")] if token else []
        # Sem ele, o banco é o único em que a credencial entra, ou o principal.
        if database:
            self._md.append(("heraclitus-database", database))
        # Queries amplas (ex.: MATCH (n) RETURN n) podem devolver dezenas de MB;
        # o default gRPC (4 MB) estoura. Subimos o limite de envio/receção.
        options = [
            ("grpc.max_receive_message_length", int(max_message_mb) * 1024 * 1024),
            ("grpc.max_send_message_length", int(max_message_mb) * 1024 * 1024),
        ]
        if server_name:
            options.append(("grpc.ssl_target_name_override", str(server_name)))
        if tls:
            if (private_key is None) != (certificate_chain is None):
                raise ValueError(
                    "private_key e certificate_chain devem ser fornecidos juntos para mTLS"
                )
            creds = grpc.ssl_channel_credentials(
                root_certificates=root_certificates,
                private_key=private_key,
                certificate_chain=certificate_chain,
            )
            self._channel = grpc.secure_channel(addr, creds, options=options)
        else:
            self._channel = grpc.insecure_channel(addr, options=options)
        self._stub = _ComEspera(rpc.HeraclitusStub(self._channel))

    # ── escrita ──────────────────────────────────────────────────────────
    def append(
        self,
        kind,
        content,
        *,
        agent_id="",
        session_id="",
        attrs=None,
        parents=None,
        hyp=None,
        sph=None,
        euc=None,
        idempotency_key="",
        valid_from=None,
        valid_to=None,
        expect=None,
        receipt=False,
        timeout=None,
        return_metadata=False,
    ):
        """Acrescenta um episódio ao log (o rio). Devolve o LSN atribuído.

        `parents` são ULIDs dos episódios que originaram este (arestas de proveniência).

        `valid_from` e `valid_to` dizem quando o facto vale: `date`, `datetime`, texto
        ISO 8601 ou milissegundos. O fim não entra.

        `expect=("of-12", 41)` só grava se o último registro do documento `of-12` ainda
        for o LSN 41; `expect=("of-12", heraclitusdb.NEW)`, se ele ainda não existir.

        `receipt=True` devolve um dicionário com o comprovante assinado em `receipt`.
        """
        req = _pedido(
            kind,
            content,
            agent_id=agent_id,
            session_id=session_id,
            attrs=attrs,
            parents=parents,
            hyp=hyp,
            sph=sph,
            euc=euc,
            idempotency_key=idempotency_key,
            valid_from=valid_from,
            valid_to=valid_to,
            expect=expect,
            receipt=receipt,
        )
        try:
            deadline = self.timeout if timeout is None else timeout
            response = self._stub.Append(req, metadata=self._md, timeout=deadline)
            if return_metadata or receipt:
                return _resultado(response)
            return response.lsn
        except grpc.RpcError as e:
            raise _erro("Append", e) from e

    def append_many(self, events, *, atomic=False, receipt=False, timeout=None):
        """Grava vários de uma vez. Cada um é um dicionário com os argumentos de `append`.

        Com `atomic=True` entram todos, seguidos, ou nenhum; só então podem ter
        `expect`. Devolve `{"results": [...], "receipt": ...}`.

            db.append_many([
                {"kind": "Oficio", "content": "v2", "attrs": {"doc_id": "of-12"}},
                {"kind": "Despacho", "content": "aprovado"},
            ], atomic=True)
        """
        req = pb.AppendBatchRequest(
            items=[_pedido(**e) for e in events], atomic=bool(atomic), receipt=bool(receipt)
        )
        try:
            deadline = self.timeout if timeout is None else timeout
            r = self._stub.AppendBatch(req, metadata=self._md, timeout=deadline)
        except grpc.RpcError as e:
            raise _erro("AppendBatch", e) from e
        return {"results": [_resultado(x) for x in r.results], "receipt": r.receipt or None}

    # ── leitura ──────────────────────────────────────────────────────────
    def query(self, gql, *, as_of=None):
        """Executa GQL/Cypher. `as_of` reconstrói o estado naquele ponto do passado:
        um LSN (inteiro), ou uma data (`date`, `datetime` ou texto ISO 8601)."""
        if as_of is not None:
            gql = self._inject_as_of(gql, as_of)
        try:
            resp = self._stub.Query(
                pb.QueryRequest(gql=gql), metadata=self._md, timeout=self.timeout
            )
        except grpc.RpcError as e:
            raise _erro("Query", e) from e
        return _loads(resp.json)

    def history(self, doc_id, *, attr=None, valid_at=None, as_of=None, proof=False):
        """Todas as versões de um documento, por ordem, e qual está em vigor.

        `valid_at` escolhe a que valia numa data; `as_of`, o que se sabia então.
        `proof=True` junta em `evidence` o pacote para o `heraclitus-verify`.
        """
        gql = f"HISTORY({_texto(doc_id)}" + (f", {_texto(attr)})" if attr else ")")
        if valid_at is not None:
            gql += f" VALID AT {_tempo(valid_at)}"
        if as_of is not None:
            gql += f" AS OF {_ponto(as_of)}"
        return self.query(gql + (" WITH PROOF" if proof else ""))

    def why(self, event_id, *, valid_at=None, as_of=None):
        """A cadeia de causas de um evento."""
        gql = f"WHY({_texto(event_id)})"
        if valid_at is not None:
            gql += f" VALID AT {_tempo(valid_at)}"
        if as_of is not None:
            gql += f" AS OF {_ponto(as_of)}"
        return self.query(gql)

    def query_df(self, gql, *, as_of=None):
        """Como `query`, mas devolve um `pandas.DataFrame` (requer pandas)."""
        import pandas as pd

        rows = self.query(gql, as_of=as_of)
        return pd.DataFrame(rows if isinstance(rows, list) else [])

    def provenance(self, ulid):
        """Proveniência: ULIDs dos episódios que originaram `ulid` (arestas `parents`).

        db.provenance("01KV7ZED...")  # -> ['01KV...', '01KV...']
        """
        res = self.query(f'PROVENANCE ("{ulid}")')
        return res if isinstance(res, list) else []

    def recall(self, text, k=10):
        """Recall semântico (ANN no manifold de produto). Devolve as k linhas mais próximas."""
        try:
            resp = self._stub.Recall(
                pb.RecallRequest(text=text, k=int(k)),
                metadata=self._md,
                timeout=self.timeout,
            )
        except grpc.RpcError as e:
            raise _erro("Recall", e) from e
        return _loads(resp.json)

    def subscribe(self, from_lsn=0, *, timeout=None):
        """Itera o rio a partir de `from_lsn` (stream). `for ev in db.subscribe(): ...`"""
        for tentativa in itertools.count():
            try:
                for ev in self._stub.Subscribe(
                    pb.SubscribeRequest(from_lsn=int(from_lsn)), metadata=self._md, timeout=timeout
                ):
                    yield {"lsn": ev.lsn, "episode": _loads(ev.episode_json)}
                return
            except grpc.RpcError as e:
                espera = _quanto_esperar(e, tentativa)  # só à entrada, antes do primeiro
                if espera is None or tentativa >= 10:
                    raise _erro("Subscribe", e) from e
            time.sleep(espera)

    def head(self):
        """LSN da cabeça do log (último evento)."""
        try:
            return self._stub.Snapshot(
                pb.SnapshotRequest(), metadata=self._md, timeout=self.timeout
            ).lsn
        except grpc.RpcError as e:
            raise _erro("Snapshot", e) from e

    # ── provas ───────────────────────────────────────────────────────────
    def prove(self, lsns):
        """O pacote de evidência destes registros, em texto JSON: guarde-o num ficheiro
        e confira-o com o `heraclitus-verify`, noutra máquina."""
        try:
            return self._stub.Prove(
                pb.ProveRequest(lsns=[int(n) for n in lsns]),
                metadata=self._md,
                timeout=self.timeout,
            ).json
        except grpc.RpcError as e:
            raise _erro("Prove", e) from e

    def signed_state(self, known_size=0):
        """O estado assinado de agora, com a prova de que continua o que tinha
        `known_size` registros. É o que o `heraclitus-auditor` pede a cada volta."""
        try:
            return self._stub.SignedState(
                pb.SignedStateRequest(known_size=int(known_size)),
                metadata=self._md,
                timeout=self.timeout,
            ).json
        except grpc.RpcError as e:
            raise _erro("SignedState", e) from e

    # ── admin / integridade ──────────────────────────────────────────────
    # ── ficheiros ────────────────────────────────────────────────────────
    def put_file(
        self,
        origem,
        *,
        agent_id,
        name="",
        media_type="",
        upload_id=None,
        kind="",
        **registo,
    ):
        """Envia um ficheiro de qualquer tamanho, em partes, e grava o registo dele.

        `origem` é um caminho ou um ficheiro aberto em binário. Com o mesmo
        `upload_id`, um envio interrompido continua onde ia. O resto é como em
        `append` (`attrs`, `parents`, `valid_from`, `expect`, `receipt`...).
        """
        if isinstance(origem, (str, os.PathLike)):
            nome = name or os.path.basename(origem)
            with open(origem, "rb") as f:
                return self.put_file(
                    f,
                    agent_id=agent_id,
                    name=nome,
                    media_type=media_type,
                    upload_id=upload_id,
                    kind=kind,
                    **registo,
                )
        upload_id = upload_id or uuid.uuid4().hex
        resumo, partes, tamanho = hashlib.sha256(), 0, 0
        try:
            r = self._stub.ListParts(
                pb.ListPartsRequest(upload_id=upload_id), metadata=self._md, timeout=self.timeout
            )
            gravadas = set(r.numbers)
            while dados := _encher(origem):
                partes += 1
                tamanho += len(dados)
                resumo.update(dados)
                if partes in gravadas:
                    continue
                self._stub.PutPart(
                    pb.PutPartRequest(
                        upload_id=upload_id, agent_id=agent_id, number=partes, data=dados
                    ),
                    metadata=self._md,
                    timeout=self.timeout,
                )
            # Concluir relê o ficheiro inteiro no servidor.
            prazo = None if self.timeout is None else self.timeout + 60 * (tamanho >> 30)
            r = self._stub.CompleteFile(
                pb.CompleteFileRequest(
                    upload_id=upload_id,
                    record=_pedido(kind, b"", agent_id=agent_id, **registo),
                    parts=partes,
                    size=tamanho,
                    sha256=resumo.hexdigest(),
                    name=name,
                    media_type=media_type,
                ),
                metadata=self._md,
                timeout=prazo,
            )
        except grpc.RpcError as e:
            raise _erro("PutFile", e) from e
        return _resultado(r)

    def read_file(self, lsn, *, offset=0, length=0):
        """Os dados do ficheiro (`name`, `media_type`, `size`, `sha256`) e um iterador
        com os bytes, do registo `lsn`. `length=0` é até ao fim."""
        for tentativa in itertools.count():
            chamada = self._stub.ReadFile(
                pb.ReadFileRequest(lsn=int(lsn), offset=int(offset), length=int(length)),
                metadata=self._md,
            )
            try:
                i = next(chamada).info
                break
            except grpc.RpcError as e:
                espera = _quanto_esperar(e, tentativa)
                if espera is None or tentativa >= 10:
                    raise _erro("ReadFile", e) from e
            time.sleep(espera)

        def bytes_():
            try:
                for c in chamada:
                    yield c.data
            except grpc.RpcError as e:
                raise _erro("ReadFile", e) from e

        info = {"name": i.name, "media_type": i.media_type, "size": i.size, "sha256": i.sha256}
        return info, bytes_()

    def download_file(self, lsn, caminho):
        """Baixa o ficheiro. Só fica em `caminho` se o SHA-256 bater com o do registo."""
        info, dados = self.read_file(lsn)
        provisorio = f"{os.fspath(caminho)}.{uuid.uuid4().hex}.parte"
        try:
            resumo = hashlib.sha256()
            with open(provisorio, "xb") as f:
                for b in dados:
                    resumo.update(b)
                    f.write(b)
                f.flush()
                os.fsync(f.fileno())
            if resumo.hexdigest() != info["sha256"]:
                raise HeraclitusError("o ficheiro não chegou inteiro", code="DATA_LOSS")
            os.replace(provisorio, caminho)
        finally:
            if os.path.exists(provisorio):
                os.remove(provisorio)
        return info

    def admin(self, op, arg="", *, demora=False):
        """Uma operação de administração. Com `demora`, espera-se sem prazo: as que
        leem a base inteira passam dos segundos de `timeout` numa base grande."""
        prazo = None if demora else self.timeout
        try:
            resp = self._stub.Admin(
                pb.AdminRequest(op=op, arg=arg), metadata=self._md, timeout=prazo
            )
            return {"ok": resp.ok, "message": resp.message}
        except grpc.RpcError as e:
            raise _erro("Admin", e) from e

    def shred(self, agent_id):
        """Crypto-shredding (§3.10): destrói a chave do agente -> o conteúdo
        cifrado desse agente fica permanentemente ilegível. O log não é mutado.
        Requer encryption_at_rest ativo no servidor."""
        return self.admin(f"shred:{agent_id}", demora=True)

    def seal(self):
        """Fecha o segmento atual do log (papel admin). A partir daí cada registro
        dele tem prova de inclusão. Devolve o segmento selado, ou None."""
        res = self.admin("seal")
        if not res["ok"]:
            raise HeraclitusError(f"seal falhou: {res['message']}")
        return _loads(res["message"])["sealed"]

    def verify(self):
        """Verificação criptográfica de integridade (Árvore de Merkle). {ok, message}."""
        return self.admin("verify", demora=True)

    def stats(self):
        """Estatísticas do servidor. {ok, message}."""
        return self.admin("stats")

    # ── helpers ──────────────────────────────────────────────────────────
    @staticmethod
    def _inject_as_of(gql, ponto):
        # Injeta 'AS OF ...' antes do RETURN (sintaxe: MATCH ... AS OF LSN n RETURN ...).
        # Procura fora dos literais: um valor "sem retorno RETURN" ou "as of"
        # dentro de aspas é dado, não sintaxe.
        fora = re.sub(r'"[^"]*"', lambda m: "_" * len(m.group()), gql)
        if re.search(r"\bAS\s+OF\b", fora, re.IGNORECASE):
            return gql
        clause = f" AS OF {_ponto(ponto)} "
        ret = re.search(r"\bRETURN\b", fora, re.IGNORECASE)
        return (
            gql.rstrip() + clause
            if ret is None
            else gql[: ret.start()] + clause + gql[ret.start() :]
        )

    def close(self):
        self._channel.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


def pseudonym(secret, value):
    """Um pseudónimo para usar em `agent_id` no lugar de um CPF ou de um nome.

    O `agent_id` é a etiqueta da chave de cada titular: fica legível no disco,
    mesmo com a cifra, e continua lá depois do apagamento. O mesmo segredo (32 ou
    mais caracteres) e o mesmo valor dão sempre o mesmo pseudónimo; sem o segredo
    não se volta atrás. Guarde-o com as chaves.
    """
    secret = secret.encode() if isinstance(secret, str) else bytes(secret)
    if len(secret.strip()) < 32:
        raise ValueError("o segredo tem de ter pelo menos 32 caracteres")
    mac = hmac.new(secret.strip(), str(value).encode(), hashlib.sha256)
    return "t-" + mac.hexdigest()[:32]


def connect(addr="127.0.0.1:7474", **kw):
    """Atalho: `db = heraclitusdb.connect()`."""
    return Client(addr, **kw)
