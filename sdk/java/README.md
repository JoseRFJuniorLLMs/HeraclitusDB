# heraclitusdb-client para Java

Cliente do **HeraclitusDB** por HTTP. Precisa do Java 11 ou mais novo e não traz dependências.

```bash
mvn -f sdk/java install
```

```xml
<dependency>
  <groupId>io.github.joserfjuniorllms</groupId>
  <artifactId>heraclitusdb-client</artifactId>
  <version>5.1.0</version>
</dependency>
```

```java
import io.github.joserfjuniorllms.heraclitusdb.*;

Heraclitus db = Heraclitus.connect("http://127.0.0.1:7475").token(System.getenv("HERACLITUS_TOKEN")).build();

Appended r = db.append(new Event("protocolo")
        .kind("Oficio")
        .content("texto da primeira versão")
        .attr("doc_id", "of-12")
        .validFrom("2026-03-01")
        .expectNew("of-12") // só se ainda não existir
        .idempotencyKey("of-12-v1")
        .receipt());

List<Map<String, Object>> linhas = db.query("MATCH (n) WHERE n.doc_id = \"of-12\" RETURN n.lsn, n.content");
Object versoes = db.history("of-12", new History().validAt("2026-03-10"));

Appended f = db.putFile(Path.of("laudo.pdf"),
        new FileUpload(new Event("protocolo")).name("laudo.pdf").mediaType("application/pdf"));
db.downloadFile(f.lsn(), Path.of("copia.pdf")); // confere o SHA-256

db.subscribe(r.lsn(), e -> {
    System.out.println(e.lsn() + " " + e.kind());
    return true; // false para parar
});
```

As recusas do servidor são `HeraclitusException`, que não obriga a um `catch`.

## Bom saber

- **Repetir sem duplicar:** com `idempotencyKey`, o cliente repete sozinho quando a rede falha, e o servidor
  não grava duas vezes. Sem ela, uma falha volta como erro, porque não se sabe se gravou.
- **Condição:** `expect` grava só se ninguém mexeu no documento entretanto. Se mexeu, o erro diz
  `conditionFailed()`.
- **Arquivos grandes:** vão em partes de 4 MiB. Com o mesmo `uploadId`, um envio interrompido continua
  de onde parou.
- **Bancos:** `withDatabase("saude")` escolhe o banco de um órgão no mesmo servidor.
- **TLS:** o cliente fala com o endereço HTTP do servidor. Fora da própria máquina, ponha o servidor
  atrás de TLS: o token vai em cada pedido.
- **Comprovantes:** guarde o `receipt` como veio. O `heraclitus-verify` confere-o sem o banco.

O roteiro de `sdk/conformidade.py` corre igual em todos os clientes, contra um servidor de verdade.

## Licença

[Apache 2.0](LICENSE). Copyright 2026 Jose R F Junior. Pode entrar num programa seu, de código aberto ou
fechado. Vale para este cliente; o servidor do HeraclitusDB continua sob a GPL 2.0.
