# Dados privados: cifrar antes de enviar, e ainda assim procurar

A cifra em repouso protege o disco: quem rouba a máquina não lê nada, mas o servidor lê. Quando nem o
servidor deve ver o conteúdo, cifre antes de enviar. O `heraclitus-private` faz isso e deixa procurar
depois, sem mandar ao servidor nem o conteúdo nem o que se procura.

É opcional e fica do lado de quem envia. O servidor não muda e não sabe que aquilo está cifrado.

```
heraclitus-private new-key --key privado.chave

heraclitus-private append --server http://127.0.0.1:7474 --key privado.chave \
    --agent t-8f2c --kind Pagamento --content "Pagamento da obra da escola" \
    --attr cpf=123.456.789-01 --attr valor=1500.00 --index cpf --words

heraclitus-private search --server http://127.0.0.1:7474 --key privado.chave --field cpf=12345678901
heraclitus-private search --server http://127.0.0.1:7474 --key privado.chave --words "obra escola"
```

- `--attr` vai cifrado. `--public-attr` fica à vista, para filtrar ou limitar o acesso, como `orgao=saude`.
- `--index` diz por quais atributos privados se vai poder procurar.
- `--words` permite procurar também pelas palavras do conteúdo.

A busca ignora acentos, maiúsculas e pontuação: `123.456.789-01` e `12345678901` são o mesmo valor.
Cada registro que volta é aberto e conferido aqui. Se algum não abre ou não tem o que se pediu, o programa
diz qual e termina com código 1.

**Guarde uma cópia do chaveiro em outro lugar.** Quem o perde não lê mais nada do que cifrou, e ninguém
pode recuperar.

## O que continua funcionando

As marcas são atributos comuns, e por isso o resto do banco serve como antes. `heraclitus-private tag
--key privado.chave doc_id=processo-12` mostra a marca de um valor, para usar em:

- `HISTORY("marca")`, com todas as versões de um documento;
- gravação condicionada à última versão;
- alcance de uma credencial, para ela só ver os registros com aquela marca;
- provas, assinatura de quem envia e entrega a outros sistemas. O `heraclitus-private open` abre o que o
  `heraclitus-delivery` entregou.

## O que o servidor ainda vê

Leia antes de decidir o que marcar.

- **O que está à vista:** `agent_id`, `kind`, `session_id`, a hora, os atributos públicos e o nome dos
  atributos marcados.
- **Repetições.** O mesmo valor no mesmo campo tem sempre a mesma marca. O servidor não sabe qual é o
  CPF, mas sabe que dois registros são do mesmo.
- **Frequências.** Em um campo com poucos valores, como sexo ou situação, dá para adivinhar pela contagem.
  Não marque campos assim. Com `--words` acontece o mesmo com palavras muito comuns: use só quando
  precisar procurar no texto.
- **O tamanho aproximado** do conteúdo, arredondado em até 12%.
- **O que foi procurado antes:** quais registros responderam a uma marca, não o que ela significa.

O servidor não consegue trocar o conteúdo de um titular pelo de outro nem inventar um resultado sem que se
note. Mas pode deixar de mostrar um registro: a busca não prova que não falta nenhum.

Quem tem credencial de escrita pode gravar outra vez um envelope verdadeiro do mesmo titular. Para saber
quem gravou cada um, use a [assinatura de quem envia](ASSINATURA_DE_AUTORIA.md).

## Trocar a chave

`heraclitus-private rotate --key privado.chave` junta uma chave nova, que passa a cifrar. As antigas
continuam no arquivo para abrir e procurar o que já existe. O que já foi gravado não é cifrado de novo.

## Apagar uma pessoa

O apagamento por `agent_id` funciona igual, se a cifra em repouso estiver ligada: a chave do servidor
some, e com ela o envelope. Só apagar o chaveiro também torna tudo ilegível, mas para todos.

## Limites

- Até 1500 palavras diferentes por registro com `--words`. Divida textos maiores.
- Procura por palavra inteira, de três letras ou mais. Não há busca por pedaço de palavra nem por faixa de
  valores.
- Fechar duas vezes o mesmo registro dá envelopes diferentes. Para repetir um envio sem resposta, repita o
  que já fechou, com a mesma chave de idempotência.

## O formato

Para usar em outra linguagem basta HMAC-SHA256 e AES-256-GCM. `LP(x)` é o tamanho de `x` em 8 bytes, o mais
significativo primeiro, seguido de `x`.

1. **Chaveiro:** uma chave por linha, `hdbpriv1_` e 32 bytes em base64url sem `=`. A primeira cifra.
2. **Derivação:** com a chave `K`, `D(p) = HMAC(K, "heraclitusdb private v1 " + p)`. Usam-se `D("id")`,
   `D("content")` e `D("tags")`. O identificador da chave são os 4 primeiros bytes de `D("id")` em
   hexadecimal.
3. **O que se cifra:** o JSON `{"content": texto, "attrs": {...}}`, ou `content_base64` se não for texto,
   completado com espaços até o tamanho `P(n)`. Até 256 bytes, `P(n)` é 256. Acima, com `e = floor(log2 n)`
   e `s = floor(log2 e) + 1`, arredonda-se `n` para cima até o múltiplo de `2^(e-s)`.
4. **Envelope:** com um sal de 32 bytes aleatórios, a chave é `HMAC(D("content"), LP(sal))`, o nonce são 12
   zeros e o contexto (AAD) é `heraclitusdb private v1`, uma quebra de linha e o `agent_id`. Grava-se
   `hdbp1.` + identificador + `.` + base64url(sal + cifrado + etiqueta).
5. **Simplificar um texto:** NFKD, tirar os sinais combinantes, minúsculas. Para um campo, tiram-se todos os
   caracteres que não são letra nem algarismo. Para palavras, separa-se por eles e ficam as de 3 ou mais.
6. **Marca de um campo:** `x` + base32 em minúsculas, sem `=`, dos 16 primeiros bytes de
   `HMAC(D("tags"), LP("field") + LP(nome) + LP(valor simplificado))`. Grava-se no atributo com esse nome.
7. **Marca de uma palavra:** com `m = HMAC(D("tags"), LP("word") + LP(palavra))`, a marca é `x` + base32 dos 8
   primeiros bytes de `m`. Os bytes 16 a 23 dão quatro números de 16 bits; cada um, módulo 2048 e em três
   algarismos hexadecimais, é um lugar, `p000` a `p7ff`. Grava-se em um dos quatro atributos que esteja
   livre naquele registro, de preferência o primeiro, e procura-se nos quatro.

```json
{
 "key": "hdbpriv1_BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc",
 "salt": "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
 "agent_id": "t-1",
 "content": "Pagamento da obra da escola José, 2ª fase",
 "attrs": {
  "cpf": "123.456.789-01",
  "valor": "1500.00"
 },
 "stored": {
  "content": "hdbp1.61c02ac6.AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh9XrSkzKYo_GYyWTnSWMJr9DU9B82Zqp145EH_t9hmrlVRtbkz1c-ofCQbvTc7G82VNAjfavW1AfYkbs1vsf5vvYE44Cg7CMZmD0NOJTLmp7TxfeIpqm1L3ILkfz8HFV4ELrc6-_z_UctKmyKXS8Y92sIsXsLf3d9ALw7QDCw598xbw_dNHRaTqIBhurHQ0obC24STtKIhzXhW5mJW-fQf3SwOa0j_wE6QX7FfNVOMxOnk4gOOKdXzeW_l93lSRqvC29qqV5bzaPGtT7hwY_LL9GgIE86YO2orFnAEWi8O_FUx20oeKBx1RUlnBvSivcgT7TO2buMzXSZokNRHsk8PQBjKfk7wsJU5ubeXz1tUoTA",
  "attrs": {
   "cpf": "xdjif5awvdjn7htg465vakltmbm",
   "p4ad": "xximdqkl4alnf6",
   "p0bb": "x2ahom5xsdepcm",
   "p2c8": "xhbjgofoxz3jwe",
   "p261": "xxvozyzvzc6fl4",
   "p764": "xzdfmbglxhgrio"
  }
 }
}
```

Em Python, com a biblioteca `cryptography`:

```python
import base64, hashlib, hmac, json, os, unicodedata
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

b64 = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()
unb64 = lambda t: base64.urlsafe_b64decode(t + "=" * (-len(t) % 4))
b32 = lambda b: "x" + base64.b32encode(b).rstrip(b"=").decode().lower()
mac = lambda k, *partes: hmac.new(k, b"".join(len(p).to_bytes(8, "big") + p for p in partes), hashlib.sha256).digest()


def dobrar(texto):
    sem_acentos = (c for c in unicodedata.normalize("NFKD", texto) if not unicodedata.category(c).startswith("M"))
    return "".join(sem_acentos).lower()


class Chave:
    def __init__(self, linha):
        k = unb64(linha.removeprefix("hdbpriv1_"))
        d = lambda p: hmac.new(k, b"heraclitusdb private v1 " + p, hashlib.sha256).digest()
        self.id, self.conteudo, self.marcas = d(b"id")[:4].hex(), d(b"content"), d(b"tags")

    def campo(self, nome, valor):
        v = "".join(c for c in dobrar(valor) if c.isalnum())
        return b32(mac(self.marcas, b"field", nome.encode(), v.encode())[:16])

    def fechar(self, agent_id, content, attrs, sal=None):
        claro = json.dumps({"content": content, "attrs": attrs}, ensure_ascii=False, separators=(",", ":")).encode()
        n = len(claro)
        if n > 256:
            e = n.bit_length() - 1
            resto = (1 << (e - e.bit_length())) - 1
        claro = claro.ljust(256 if n <= 256 else (n + resto) & ~resto)
        sal = sal or os.urandom(32)
        aad = b"heraclitusdb private v1\n" + agent_id.encode()
        cifrado = AESGCM(mac(self.conteudo, sal)).encrypt(bytes(12), claro, aad)
        return f"hdbp1.{self.id}.{b64(sal + cifrado)}"

    def abrir(self, agent_id, content):
        b = unb64(content.split(".")[2])
        aad = b"heraclitusdb private v1\n" + agent_id.encode()
        return json.loads(AESGCM(mac(self.conteudo, b[:32])).decrypt(bytes(12), b[32:], aad))
```
