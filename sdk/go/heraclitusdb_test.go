// SPDX-License-Identifier: Apache-2.0

package heraclitusdb

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestAsOfForaDasAspas(t *testing.T) {
	tem := func(q, certo string) {
		if r := comAsOf(q, LSN(7)); r != certo {
			t.Errorf("%q", r)
		}
	}
	tem(`MATCH (n) WHERE n.a = "RETURN" RETURN n`, `MATCH (n) WHERE n.a = "RETURN"  AS OF LSN 7 RETURN n`)
	tem(`MATCH (n) AS OF LSN 1 RETURN n`, `MATCH (n) AS OF LSN 1 RETURN n`)
}

// O roteiro comum aos clientes, contra um servidor de verdade: ver sdk/conformidade.py.
func servidor(t *testing.T) (*Client, string) {
	url := os.Getenv("HERACLITUS_URL")
	if url == "" {
		t.Skip("sem HERACLITUS_URL")
	}
	b := make([]byte, 4)
	rand.Read(b)
	return New(url, Options{Token: os.Getenv("HERACLITUS_TOKEN")}), hex.EncodeToString(b)
}

func certo[T any](v T, err error) func(*testing.T) T {
	return func(t *testing.T) T {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
}

func recusa(t *testing.T, err error, codigo string) {
	t.Helper()
	var e *Error
	if !errors.As(err, &e) || e.Code != codigo {
		t.Fatalf("queria %s, veio %v", codigo, err)
	}
}

func TestAcimaDoLimiteDePedidosNadaSePerdeNemSeRepete(t *testing.T) {
	db, x := servidor(t)
	ctx := context.Background()
	const n = 300
	erros := make(chan error, n)
	for i := 0; i < n; i++ {
		go func(i int) {
			_, err := db.Append(ctx, Event{
				AgentID: "a", Content: []byte("n" + strconv.Itoa(i)), Attrs: map[string]string{"rajada": x},
			})
			erros <- err
		}(i)
	}
	for i := 0; i < n; i++ {
		if err := <-erros; err != nil {
			t.Fatal(err)
		}
	}
	var gravados []struct{ Content string }
	err := db.QueryInto(ctx, `MATCH (n) WHERE n.rajada = "`+x+`" RETURN n LIMIT 1000`, &gravados)
	unicos := map[string]bool{}
	for _, g := range gravados {
		unicos[g.Content] = true
	}
	if err != nil || len(gravados) != n || len(unicos) != n {
		t.Fatalf("%d gravados, %d diferentes, %v", len(gravados), len(unicos), err)
	}
}

func TestGravarRepetirECondicoes(t *testing.T) {
	db, x := servidor(t)
	ctx := context.Background()
	doc := "of-" + x
	v1 := Event{
		AgentID: "protocolo", Kind: "Oficio", Content: []byte("primeira versão"),
		Attrs: map[string]string{"doc_id": doc}, ValidFrom: "2026-03-01", IdempotencyKey: doc + "-v1",
		Expect: &Expect{Value: doc}, Receipt: true,
	}
	r := certo(db.Append(ctx, v1))(t)
	if r.Deduplicated || len(r.EventID) != 26 || !json.Valid(r.Receipt) {
		t.Fatalf("%+v", r)
	}
	if o := certo(db.Append(ctx, v1))(t); !o.Deduplicated || o.LSN != r.LSN {
		t.Fatalf("%+v", o)
	}
	v1.Content = []byte("outro")
	_, err := db.Append(ctx, v1)
	recusa(t, err, "idempotency_conflict")
	_, err = db.Append(ctx, Event{AgentID: "a", Attrs: v1.Attrs, Expect: &Expect{Value: doc}})
	recusa(t, err, "condition_failed")

	lote := certo(db.AppendBatch(ctx, []Event{
		{AgentID: "protocolo", Kind: "Oficio", Content: []byte("segunda versão"), Attrs: v1.Attrs,
			ValidFrom: "2026-03-10", Expect: &Expect{Value: doc, LastLSN: At(r.LSN)}},
		{AgentID: "protocolo", Kind: "Despacho", Content: []byte{0, 255}, Parents: []string{r.EventID}},
	}, BatchOptions{Atomic: true, Receipt: true}))(t)
	if lote.Results[1].LSN != lote.Results[0].LSN+1 || len(lote.Receipt) == 0 {
		t.Fatalf("%+v", lote)
	}

	tem := func(b json.RawMessage, s string, quer bool) {
		t.Helper()
		if strings.Contains(string(b), s) != quer {
			t.Fatalf("%q: %s", s, b)
		}
	}
	tem(certo(db.History(ctx, doc, HistoryOptions{}))(t), "segunda", true)
	tem(certo(db.History(ctx, doc, HistoryOptions{AsOf: LSN(r.LSN + 1)}))(t), "segunda", false)
	tem(certo(db.History(ctx, doc, HistoryOptions{ValidAt: "2026-03-05"}))(t), "primeira", true)
	tem(certo(db.Why(ctx, lote.Results[1].EventID, HistoryOptions{}))(t), r.EventID, true)
	if _, err := db.History(ctx, `a"b`, HistoryOptions{}); err == nil {
		t.Fatal("aceitou aspas")
	}
	q := `MATCH (n) WHERE n.doc_id = "` + doc + `" RETURN n.lsn`
	var linhas []map[string]any
	if err := db.QueryInto(ctx, q, &linhas); err != nil || len(linhas) != 2 {
		t.Fatal(err, linhas)
	}
	var antes []any
	json.Unmarshal(certo(db.QueryAsOf(ctx, q, LSN(r.LSN+1)))(t), &antes)
	if len(antes) != 1 {
		t.Fatal(antes)
	}
	certo(db.QueryAsOf(ctx, q, Time(time.Now())))(t)
	_, err = db.Query(ctx, "ISTO NÃO É NADA")
	recusa(t, err, "invalid_argument")
	certo(db.Prove(ctx, r.LSN, lote.Results[0].LSN))(t)
	certo(db.SignedState(ctx, 1))(t)

	var vistos []StoredEvent
	chega := errors.New("chega")
	err = db.Subscribe(ctx, r.LSN, func(e StoredEvent) error {
		if vistos = append(vistos, e); len(vistos) == 3 {
			return chega
		}
		return nil
	})
	if !errors.Is(err, chega) || string(vistos[0].Content) != "primeira versão" ||
		!bytes.Equal(vistos[2].Content, []byte{0, 255}) || vistos[2].LSN != r.LSN+2 {
		t.Fatalf("%v %+v", err, vistos)
	}
}

type falha struct{}

func (falha) Read([]byte) (int, error) { return 0, errors.New("a luz faltou") }

func TestFicheirosEmPartes(t *testing.T) {
	db, x := servidor(t)
	ctx := context.Background()
	dados := bytes.Repeat([]byte("HeraclitusDB "), 9<<20/13)
	f := File{Record: Event{AgentID: "protocolo"}, UploadID: "go-" + x, Name: "laudo nº 1.pdf", MediaType: "application/pdf"}
	// Um envio que se interrompe depois da primeira parte.
	if _, err := db.PutFile(ctx, io.MultiReader(bytes.NewReader(dados[:5<<20]), falha{}), f); err == nil {
		t.Fatal("não falhou")
	}
	r := certo(db.PutFile(ctx, bytes.NewReader(dados), f))(t)
	i, de, err := db.ReadFile(ctx, r.LSN, 4<<20-5, 10)
	if err != nil {
		t.Fatal(err)
	}
	troco := certo(io.ReadAll(de))(t)
	de.Close()
	soma := sha256.Sum256(dados)
	if i.Size != int64(len(dados)) || i.SHA256 != hex.EncodeToString(soma[:]) || !bytes.Equal(troco, dados[4<<20-5:4<<20+5]) {
		t.Fatalf("%+v %q", i, troco)
	}
	pasta := t.TempDir()
	i = certo(db.DownloadFile(ctx, r.LSN, filepath.Join(pasta, "laudo.pdf")))(t)
	if lido := certo(os.ReadFile(filepath.Join(pasta, "laudo.pdf")))(t); i.Name != f.Name || !bytes.Equal(lido, dados) {
		t.Fatal(i)
	}
	if l := certo(os.ReadDir(pasta))(t); len(l) != 1 {
		t.Fatal(l)
	}
	_, _, err = db.ReadFile(ctx, 999_999_999, 0, 0)
	recusa(t, err, "not_found")
}

func TestBancosEUtilizadores(t *testing.T) {
	db, x := servidor(t)
	ctx := context.Background()
	banco := "g" + x
	certo(db.Admin(ctx, "database-create", banco))(t)
	_, err := db.Admin(ctx, "database-create", "Nome Mau!")
	recusa(t, err, "admin_failed")
	var ana struct{ Token string }
	json.Unmarshal(certo(db.Admin(ctx, "user-create", map[string]any{
		"principal": "ana-" + banco, "roles": []string{"writer", "reader"}, "databases": []string{banco},
	}))(t), &ana)
	dela := New(db.url, Options{Token: ana.Token, Database: banco})
	if r := certo(dela.Append(ctx, Event{AgentID: "ana", Content: []byte("só aqui")}))(t); r.LSN != 0 {
		t.Fatal(r)
	}
	_, err = dela.Admin(ctx, "users", nil)
	recusa(t, err, "permission_denied")
	_, err = dela.WithDatabase("principal").Query(ctx, "MATCH (n) RETURN n")
	recusa(t, err, "unauthenticated")
	certo(db.Admin(ctx, "user-block", "ana-"+banco))(t)
	_, err = dela.Append(ctx, Event{AgentID: "ana"})
	recusa(t, err, "unauthenticated")
}
