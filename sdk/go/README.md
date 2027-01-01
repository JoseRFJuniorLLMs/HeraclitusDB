# heraclitusdb para Go

Cliente do **HeraclitusDB** por HTTP, só com a biblioteca padrão. Precisa do Go 1.21 ou mais novo.

```bash
go get github.com/JoseRFJuniorLLMs/HeraclitusDB/sdk/go
```

```go
import heraclitusdb "github.com/JoseRFJuniorLLMs/HeraclitusDB/sdk/go"

db := heraclitusdb.New("http://127.0.0.1:7475", heraclitusdb.Options{Token: os.Getenv("HERACLITUS_TOKEN")})

r, err := db.Append(ctx, heraclitusdb.Event{
	AgentID:        "protocolo",
	Kind:           "Oficio",
	Content:        []byte("texto da primeira versão"),
	Attrs:          map[string]string{"doc_id": "of-12"},
	ValidFrom:      "2026-03-01",
	Expect:         &heraclitusdb.Expect{Value: "of-12"}, // só se ainda não existir
	IdempotencyKey: "of-12-v1",
	Receipt:        true,
})

var linhas []struct{ Lsn uint64 `json:"n.lsn"` }
err = db.QueryInto(ctx, `MATCH (n) WHERE n.doc_id = "of-12" RETURN n.lsn`, &linhas)
versoes, err := db.History(ctx, "of-12", heraclitusdb.HistoryOptions{ValidAt: "2026-03-10"})

f, err := db.PutFile(ctx, arquivo, heraclitusdb.File{
	Record: heraclitusdb.Event{AgentID: "protocolo"}, Name: "laudo.pdf", MediaType: "application/pdf",
})
info, err := db.DownloadFile(ctx, f.LSN, "copia.pdf") // confere o SHA-256

err = db.Subscribe(ctx, r.LSN, func(e heraclitusdb.StoredEvent) error {
	fmt.Println(e.LSN, e.Kind)
	return nil
})
```

As recusas do servidor são `*heraclitusdb.Error`: use `errors.As`.

## Bom saber

- **Repetir sem duplicar:** com `IdempotencyKey`, o cliente repete sozinho quando a rede falha, e o servidor
  não grava duas vezes. Sem ela, uma falha volta como erro, porque não se sabe se gravou.
- **Condição:** `Expect` grava só se ninguém mexeu no documento entretanto. Se mexeu, o erro diz
  `ConditionFailed()`.
- **Arquivos grandes:** vão em partes de 4 MiB. Com o mesmo `UploadID`, um envio interrompido continua
  de onde parou.
- **Bancos:** `WithDatabase("saude")` escolhe o banco de um órgão no mesmo servidor.
- **TLS:** o cliente fala com o endereço HTTP do servidor. Fora da própria máquina, ponha o servidor
  atrás de TLS: o token vai em cada pedido.
- **Comprovantes:** guarde o `receipt` como veio. O `heraclitus-verify` confere-o sem o banco.

O roteiro de `sdk/conformidade.py` corre igual em todos os clientes, contra um servidor de verdade.

## Licença

[Apache 2.0](LICENSE). Copyright 2026 Jose R F Junior. Pode entrar num programa seu, de código aberto ou
fechado. Vale para este cliente; o servidor do HeraclitusDB continua sob a GPL 2.0.
