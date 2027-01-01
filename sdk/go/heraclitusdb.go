// SPDX-License-Identifier: Apache-2.0

// Package heraclitusdb é o cliente do HeraclitusDB por HTTP, sem dependências.
package heraclitusdb

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	mrand "math/rand"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// PartSize é o tamanho de cada parte de um ficheiro.
const PartSize = 4 << 20

// Error é uma recusa do servidor. Status é 0 se ele nem respondeu.
type Error struct {
	Status  int
	Code    string
	Message string
	// RetryAfter é quanto o servidor manda esperar, se o disse.
	RetryAfter time.Duration
	causa      error
}

func (e *Error) Error() string { return "heraclitusdb: " + e.Message }
func (e *Error) Unwrap() error { return e.causa }

// ConditionFailed diz se a condição de Expect já não era verdade: nada foi gravado.
func (e *Error) ConditionFailed() bool { return e.Code == "condition_failed" }

// Retryable diz se vale a pena tentar outra vez.
func (e *Error) Retryable() bool {
	return e.Status == 0 || e.Status == http.StatusTooManyRequests || e.Status == http.StatusServiceUnavailable
}

// RateLimited diz se o pedido passou do limite. O servidor recusou-o sem o correr:
// nada foi gravado.
func (e *Error) RateLimited() bool { return e.Code == "too_many_requests" }

// Expect: "o último registo cujo atributo Attr vale Value ainda é o LastLSN". Com
// LastLSN a nil, "ainda não existe nenhum". Attr vazio é doc_id.
type Expect struct {
	Attr    string  `json:"attr"`
	Value   string  `json:"value"`
	LastLSN *uint64 `json:"last_lsn,omitempty"`
}

// At é um LSN para pôr em Expect.LastLSN.
func At(lsn uint64) *uint64 { return &lsn }

// Event é um evento a gravar. AgentID é a pessoa, o sistema ou o titular a quem o
// registo pertence.
type Event struct {
	AgentID   string
	SessionID string
	Kind      string
	Content   []byte
	Attrs     map[string]string
	Parents   []string
	// Com ela, repetir o mesmo evento não o duplica.
	IdempotencyKey string
	// Uma data ISO 8601, como "2026-03-10" ou time.Time.Format(time.RFC3339).
	ValidFrom string
	ValidTo   string
	Expect    *Expect
	// Pede o comprovante assinado na resposta.
	Receipt bool
}

type eventoJSON struct {
	AgentID        string            `json:"agent_id"`
	SessionID      string            `json:"session_id,omitempty"`
	Kind           string            `json:"kind,omitempty"`
	Content        *string           `json:"content,omitempty"`
	ContentBase64  string            `json:"content_base64,omitempty"`
	Attrs          map[string]string `json:"attrs,omitempty"`
	Parents        []string          `json:"parents,omitempty"`
	IdempotencyKey string            `json:"idempotency_key,omitempty"`
	ValidFrom      string            `json:"valid_from,omitempty"`
	ValidTo        string            `json:"valid_to,omitempty"`
	Expect         *Expect           `json:"expect,omitempty"`
	Receipt        bool              `json:"receipt,omitempty"`
	File           *ficheiroJSON     `json:"file,omitempty"`
}

type ficheiroJSON struct {
	Parts     int    `json:"parts"`
	Size      int64  `json:"size"`
	SHA256    string `json:"sha256"`
	Name      string `json:"name"`
	MediaType string `json:"media_type"`
}

func (e Event) corpo() eventoJSON {
	j := eventoJSON{
		AgentID: e.AgentID, SessionID: e.SessionID, Kind: e.Kind, Attrs: e.Attrs, Parents: e.Parents,
		IdempotencyKey: e.IdempotencyKey, ValidFrom: e.ValidFrom, ValidTo: e.ValidTo, Expect: e.Expect,
		Receipt: e.Receipt,
	}
	if utf8.Valid(e.Content) {
		if len(e.Content) > 0 {
			s := string(e.Content)
			j.Content = &s
		}
	} else {
		j.ContentBase64 = base64.StdEncoding.EncodeToString(e.Content)
	}
	return j
}

// Appended é o que ficou gravado. Receipt é o JSON que o heraclitus-verify confere.
type Appended struct {
	LSN          uint64          `json:"lsn"`
	EventID      string          `json:"event_id"`
	Deduplicated bool            `json:"deduplicated"`
	Receipt      json.RawMessage `json:"receipt,omitempty"`
}

// AppendedBatch é o resultado de AppendBatch.
type AppendedBatch struct {
	Results []Appended      `json:"results"`
	Receipt json.RawMessage `json:"receipt,omitempty"`
}

// StoredEvent é um evento lido do log.
type StoredEvent struct {
	LSN        uint64            `json:"lsn"`
	EventID    string            `json:"id"`
	AgentID    string            `json:"agent_id"`
	SessionID  string            `json:"session_id"`
	Kind       string            `json:"kind"`
	Content    []byte            `json:"-"`
	Attrs      map[string]string `json:"attrs"`
	Parents    []string          `json:"parents"`
	RecordedAt string            `json:"recorded_at"`
	ValidFrom  *int64            `json:"valid_from"`
	ValidTo    *int64            `json:"valid_to"`
}

// Options do cliente. O valor zero serve para um servidor sem credenciais.
type Options struct {
	Token    string
	Database string
	// Prazo de cada pedido. Omissão: 30 s.
	Timeout time.Duration
	// Quantas vezes se repete o que é seguro repetir. Omissão: 3; -1 é nunca.
	Retries int
	// Para TLS com certificado próprio, proxy, etc.
	HTTPClient *http.Client
}

// Client fala com um servidor. Pode ser usado por várias goroutines.
type Client struct {
	url string
	o   Options
}

// New cria um cliente. url é o endereço HTTP do servidor, como http://127.0.0.1:7475.
func New(url string, o Options) *Client {
	if o.Timeout == 0 {
		o.Timeout = 30 * time.Second
	}
	if o.Retries == 0 {
		o.Retries = 3
	}
	if o.HTTPClient == nil {
		o.HTTPClient = http.DefaultClient
	}
	return &Client{strings.TrimRight(url, "/"), o}
}

// WithDatabase é o mesmo servidor e a mesma credencial, noutro banco.
func (c *Client) WithDatabase(nome string) *Client {
	o := c.o
	o.Database = nome
	return &Client{c.url, o}
}

type pedido struct {
	metodo, rota string
	tipo         string
	corpo        []byte
	intervalo    string
	umaVez       bool
	prazo        time.Duration // 0 = o do cliente; negativo = nenhum
}

type comCancelamento struct {
	io.ReadCloser
	cancelar context.CancelFunc
}

func (c comCancelamento) Close() error {
	defer c.cancelar()
	return c.ReadCloser.Close()
}

func (c *Client) tentar(ctx context.Context, p pedido) (*http.Response, error) {
	cancelar := func() {}
	if prazo := p.prazo; prazo >= 0 {
		if prazo == 0 {
			prazo = c.o.Timeout
		}
		ctx, cancelar = context.WithTimeout(ctx, prazo)
	}
	req, err := http.NewRequestWithContext(ctx, p.metodo, c.url+p.rota, bytes.NewReader(p.corpo))
	if err != nil {
		cancelar()
		return nil, err
	}
	if p.tipo != "" {
		req.Header.Set("Content-Type", p.tipo)
	}
	if p.intervalo != "" {
		req.Header.Set("Range", p.intervalo)
	}
	if c.o.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.o.Token)
	}
	if c.o.Database != "" {
		req.Header.Set("X-Heraclitus-Database", c.o.Database)
	}
	r, err := c.o.HTTPClient.Do(req)
	if err != nil {
		cancelar()
		return nil, &Error{Code: "unavailable", Message: err.Error(), causa: err}
	}
	r.Body = comCancelamento{r.Body, cancelar}
	if r.StatusCode < 300 {
		return r, nil
	}
	defer r.Body.Close()
	texto, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	var e struct {
		Error, Message string
		RetryAfterMs   int64 `json:"retry_after_ms"`
	}
	if json.Unmarshal(texto, &e) != nil || e.Message == "" {
		e.Error, e.Message = "internal", r.Status+" "+string(texto)
	}
	return nil, &Error{
		Status: r.StatusCode, Code: e.Error, Message: e.Message,
		RetryAfter: time.Duration(e.RetryAfterMs) * time.Millisecond,
	}
}

func dormir(ctx context.Context, tentativa int) error {
	return esperar(ctx, acaso(200*time.Millisecond<<min(tentativa, 6)))
}

// acaso dá entre d e o dobro, para os clientes não voltarem todos ao mesmo tempo.
func acaso(d time.Duration) time.Duration {
	return time.Duration(float64(d) * (1 + mrand.Float64()))
}

func esperar(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func (c *Client) pedir(ctx context.Context, p pedido) (*http.Response, error) {
	inicio, prazo := time.Now(), p.prazo
	if prazo == 0 {
		prazo = c.o.Timeout
	}
	for i, limitado := 0, 0; ; {
		r, err := c.tentar(ctx, p)
		var e *Error
		if err == nil || ctx.Err() != nil || !errors.As(err, &e) {
			return r, err
		}
		// O que passou do limite não correu: repete-se sempre, até ao prazo.
		if e.RateLimited() && c.o.Retries > 0 {
			d := acaso(max(e.RetryAfter, 50*time.Millisecond<<min(limitado, 4)))
			if prazo >= 0 && time.Since(inicio)+d > prazo {
				return nil, err
			}
			limitado++
			if err := esperar(ctx, d); err != nil {
				return nil, err
			}
			continue
		}
		if p.umaVez || i >= c.o.Retries || !e.Retryable() {
			return nil, err
		}
		if err := dormir(ctx, i); err != nil {
			return nil, err
		}
		i++
	}
}

func (c *Client) ler(ctx context.Context, p pedido) ([]byte, error) {
	r, err := c.pedir(ctx, p)
	if err != nil {
		return nil, err
	}
	defer r.Body.Close()
	return io.ReadAll(r.Body)
}

func (c *Client) json(ctx context.Context, rota string, corpo any, p pedido) ([]byte, error) {
	b, err := json.Marshal(corpo)
	if err != nil {
		return nil, err
	}
	p.metodo, p.rota, p.tipo, p.corpo = http.MethodPost, rota, "application/json", b
	return c.ler(ctx, p)
}

// Append grava um evento. Só volta depois de ele estar no disco. Sem IdempotencyKey
// não se repete sozinho: não se sabe se a primeira tentativa gravou.
func (c *Client) Append(ctx context.Context, e Event) (r Appended, err error) {
	b, err := c.json(ctx, "/v1/events", e.corpo(), pedido{umaVez: e.IdempotencyKey == ""})
	if err == nil {
		err = json.Unmarshal(b, &r)
	}
	return r, err
}

// BatchOptions de AppendBatch.
type BatchOptions struct {
	// Todos ou nenhum.
	Atomic bool
	// Um comprovante para o lote inteiro.
	Receipt bool
}

// AppendBatch grava vários eventos de uma vez.
func (c *Client) AppendBatch(ctx context.Context, eventos []Event, o BatchOptions) (r AppendedBatch, err error) {
	corpo := struct {
		Events  []eventoJSON `json:"events"`
		Atomic  bool         `json:"atomic"`
		Receipt bool         `json:"receipt"`
	}{make([]eventoJSON, len(eventos)), o.Atomic, o.Receipt}
	umaVez := false
	for i, e := range eventos {
		corpo.Events[i] = e.corpo()
		umaVez = umaVez || e.IdempotencyKey == ""
	}
	b, err := c.json(ctx, "/v1/events", corpo, pedido{umaVez: umaVez})
	if err == nil {
		err = json.Unmarshal(b, &r)
	}
	return r, err
}

// Point é um ponto no tempo do banco: LSN(n) ou Time(t).
type Point struct{ gql string }

// LSN é o banco quando tinha n registos.
func LSN(n uint64) Point { return Point{"LSN " + strconv.FormatUint(n, 10)} }

// Time é o que se sabia naquele instante.
func Time(t time.Time) Point { return Point{`TIMESTAMP "` + t.Format(time.RFC3339Nano) + `"`} }

func literal(s string) (string, error) {
	if strings.Contains(s, `"`) {
		return "", fmt.Errorf("heraclitusdb: a linguagem de consulta não aceita aspas num valor: %s", s)
	}
	return `"` + s + `"`, nil
}

var (
	aspas   = regexp.MustCompile(`"[^"]*"`)
	jaTem   = regexp.MustCompile(`(?i)\bAS\s+OF\b`)
	retorno = regexp.MustCompile(`(?i)\bRETURN\b`)
)

func comAsOf(gql string, p Point) string {
	if p.gql == "" {
		return gql
	}
	// Dentro de aspas é dado, não sintaxe.
	fora := aspas.ReplaceAllStringFunc(gql, func(m string) string { return strings.Repeat("_", len(m)) })
	if jaTem.MatchString(fora) {
		return gql
	}
	clausula := " AS OF " + p.gql + " "
	if i := retorno.FindStringIndex(fora); i != nil {
		return gql[:i[0]] + clausula + gql[i[0]:]
	}
	return strings.TrimRight(gql, " \n\t") + clausula
}

// Query devolve o JSON de uma consulta: uma lista de linhas, ou o texto de um EXPLAIN.
func (c *Client) Query(ctx context.Context, gql string) (json.RawMessage, error) {
	return c.QueryAsOf(ctx, gql, Point{})
}

// QueryAsOf consulta o banco como estava em p.
func (c *Client) QueryAsOf(ctx context.Context, gql string, p Point) (json.RawMessage, error) {
	return c.json(ctx, "/v1/query", map[string]string{"gql": comAsOf(gql, p)}, pedido{})
}

// QueryInto é Query com as linhas já em destino, um ponteiro para uma slice de structs
// ou de maps.
func (c *Client) QueryInto(ctx context.Context, gql string, destino any) error {
	b, err := c.Query(ctx, gql)
	if err != nil {
		return err
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	return d.Decode(destino)
}

// HistoryOptions de History e Why.
type HistoryOptions struct {
	// O atributo que identifica o documento. Omissão: doc_id.
	Attr string
	// A versão que valia nesta data ("2026-03-10").
	ValidAt string
	// O que se sabia neste ponto.
	AsOf Point
	// Junta a prova de cada versão.
	Proof bool
}

func (c *Client) historia(ctx context.Context, funcao, id string, o HistoryOptions) (json.RawMessage, error) {
	id, err := literal(id)
	if err != nil {
		return nil, err
	}
	q := funcao + "(" + id
	if o.Attr != "" {
		attr, err := literal(o.Attr)
		if err != nil {
			return nil, err
		}
		q += ", " + attr
	}
	q += ")"
	if o.ValidAt != "" {
		v, err := literal(o.ValidAt)
		if err != nil {
			return nil, err
		}
		q += " VALID AT " + v
	}
	if o.AsOf.gql != "" {
		q += " AS OF " + o.AsOf.gql
	}
	if o.Proof {
		q += " WITH PROOF"
	}
	return c.Query(ctx, q)
}

// History traz todas as versões de um documento, e a que está em vigor.
func (c *Client) History(ctx context.Context, docID string, o HistoryOptions) (json.RawMessage, error) {
	return c.historia(ctx, "HISTORY", docID, o)
}

// Why traz a cadeia de causas de um evento.
func (c *Client) Why(ctx context.Context, eventID string, o HistoryOptions) (json.RawMessage, error) {
	o.Attr, o.Proof = "", false
	return c.historia(ctx, "WHY", eventID, o)
}

// Prove devolve o pacote de evidência que o heraclitus-verify confere.
func (c *Client) Prove(ctx context.Context, lsns ...uint64) (json.RawMessage, error) {
	return c.json(ctx, "/v1/prove", map[string][]uint64{"lsns": lsns}, pedido{})
}

// SignedState devolve o estado assinado do log, e a prova de que continua o que tinha
// knownSize registos (0 se ainda não se conhece nenhum).
func (c *Client) SignedState(ctx context.Context, knownSize uint64) (json.RawMessage, error) {
	return c.ler(ctx, pedido{metodo: http.MethodGet, rota: fmt.Sprintf("/v1/state?known_size=%d", knownSize)})
}

// Admin faz uma operação de administração. arg é texto, ou o que se queira em JSON.
func (c *Client) Admin(ctx context.Context, op string, arg any) (json.RawMessage, error) {
	b, err := c.json(ctx, "/v1/admin", map[string]any{"op": op, "arg": arg}, pedido{umaVez: true})
	if err != nil {
		return nil, err
	}
	var r struct {
		OK      bool            `json:"ok"`
		Message json.RawMessage `json:"message"`
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, err
	}
	if !r.OK {
		return nil, &Error{Status: 200, Code: "admin_failed", Message: string(r.Message)}
	}
	return r.Message, nil
}

// Subscribe chama f com cada evento do log a partir de fromLSN e, depois, com o que for
// entrando. Religa sozinho. Acaba quando f devolve um erro, ou com o ctx.
func (c *Client) Subscribe(ctx context.Context, fromLSN uint64, f func(StoredEvent) error) error {
	for falhas := 0; ; falhas++ {
		visto, parou, err := c.seguir(ctx, &fromLSN, f)
		if visto {
			falhas = 0
		}
		if parou || ctx.Err() != nil {
			return errors.Join(err, ctx.Err())
		}
		var e *Error
		if errors.As(err, &e) && (!e.Retryable() || e.Code == "unauthenticated" || falhas >= c.o.Retries) {
			return err
		}
		if err := dormir(ctx, falhas); err != nil {
			return err
		}
	}
}

func (c *Client) seguir(ctx context.Context, de *uint64, f func(StoredEvent) error) (visto, parou bool, err error) {
	r, err := c.pedir(ctx, pedido{metodo: http.MethodGet, rota: fmt.Sprintf("/v1/events?from_lsn=%d", *de), prazo: -1})
	if err != nil {
		return false, false, err
	}
	defer r.Body.Close()
	leitor := bufio.NewReaderSize(r.Body, 64<<10)
	for {
		linha, err := leitor.ReadBytes('\n')
		if err != nil {
			return visto, false, &Error{Code: "unavailable", Message: "a ligação acabou: " + err.Error(), causa: err}
		}
		if len(linha) == 1 {
			continue
		}
		var j struct {
			StoredEvent
			Content        string
			Error, Message string
		}
		if err := json.Unmarshal(linha, &j); err != nil {
			return visto, true, err
		}
		if j.Error != "" {
			return visto, false, &Error{Status: http.StatusServiceUnavailable, Code: j.Error, Message: j.Message}
		}
		e := j.StoredEvent
		e.Content = []byte(j.Content)
		if h, ok := strings.CutPrefix(j.Content, "hex:"); ok {
			if e.Content, err = hex.DecodeString(h); err != nil {
				return visto, true, err
			}
		}
		visto = true
		if err := f(e); err != nil {
			return visto, true, err
		}
		*de = e.LSN + 1
	}
}

// File são os dados de um ficheiro a enviar. O registo não leva Content nem
// IdempotencyKey: quem o identifica é o UploadID.
type File struct {
	Record Event
	// Com o mesmo, um envio interrompido continua onde ia. Vazio: um novo.
	UploadID  string
	Name      string
	MediaType string
}

// PutFile envia um ficheiro de qualquer tamanho, em partes. Os outros só o vêem depois
// de o servidor conferir o SHA-256 do conjunto.
func (c *Client) PutFile(ctx context.Context, de io.Reader, f File) (r Appended, err error) {
	if f.UploadID == "" {
		b := make([]byte, 16)
		if _, err := rand.Read(b); err != nil {
			return r, err
		}
		f.UploadID = hex.EncodeToString(b)
	}
	envio := "/v1/files/" + url.PathEscape(f.UploadID)
	b, err := c.ler(ctx, pedido{metodo: http.MethodGet, rota: envio + "/parts"})
	if err != nil {
		return r, err
	}
	var gravadas struct{ Parts []int }
	if err := json.Unmarshal(b, &gravadas); err != nil {
		return r, err
	}
	ja := make(map[int]bool, len(gravadas.Parts))
	for _, n := range gravadas.Parts {
		ja[n] = true
	}
	dono := "?agent_id=" + url.QueryEscape(f.Record.AgentID)
	resumo := sha256.New()
	j := ficheiroJSON{Name: f.Name, MediaType: f.MediaType}
	parte := make([]byte, PartSize)
	for fim := false; !fim; {
		n, err := io.ReadFull(de, parte)
		if fim = err == io.EOF || err == io.ErrUnexpectedEOF; err != nil && !fim {
			return r, err
		}
		if n == 0 {
			break
		}
		j.Parts++
		j.Size += int64(n)
		resumo.Write(parte[:n])
		if ja[j.Parts] {
			continue
		}
		rota := fmt.Sprintf("%s/parts/%d%s", envio, j.Parts, dono)
		if _, err := c.ler(ctx, pedido{metodo: http.MethodPut, rota: rota, corpo: parte[:n]}); err != nil {
			return r, err
		}
	}
	j.SHA256 = hex.EncodeToString(resumo.Sum(nil))
	corpo := f.Record.corpo()
	corpo.File = &j
	// Concluir relê o ficheiro inteiro no servidor.
	b, err = c.json(ctx, envio, corpo, pedido{prazo: c.o.Timeout + time.Duration(j.Size>>30)*time.Minute})
	if err == nil {
		err = json.Unmarshal(b, &r)
	}
	return r, err
}

// FileInfo é o que o registo diz de um ficheiro.
type FileInfo struct {
	Name      string
	MediaType string
	Size      int64
	SHA256    string
}

// ReadFile abre o ficheiro do registo lsn a partir de offset. length 0 é até ao fim.
// Quem chama fecha o leitor.
func (c *Client) ReadFile(ctx context.Context, lsn uint64, offset, length int64) (FileInfo, io.ReadCloser, error) {
	p := pedido{metodo: http.MethodGet, rota: fmt.Sprintf("/v1/files/%d/content", lsn), prazo: -1}
	if offset > 0 || length > 0 {
		p.intervalo = fmt.Sprintf("bytes=%d-", offset)
		if length > 0 {
			p.intervalo += strconv.FormatInt(offset+length-1, 10)
		}
	}
	r, err := c.pedir(ctx, p)
	if err != nil {
		return FileInfo{}, nil, err
	}
	i := FileInfo{
		MediaType: r.Header.Get("Content-Type"),
		Size:      r.ContentLength,
		SHA256:    strings.Trim(r.Header.Get("ETag"), `"`),
	}
	if _, nome, ok := strings.Cut(r.Header.Get("Content-Disposition"), "''"); ok {
		i.Name, _ = url.PathUnescape(nome)
	}
	if _, total, ok := strings.Cut(r.Header.Get("Content-Range"), "/"); ok {
		i.Size, _ = strconv.ParseInt(total, 10, 64)
	}
	return i, r.Body, nil
}

// DownloadFile baixa o ficheiro para caminho. Só fica lá se o SHA-256 bater com o do
// registo.
func (c *Client) DownloadFile(ctx context.Context, lsn uint64, caminho string) (i FileInfo, err error) {
	i, de, err := c.ReadFile(ctx, lsn, 0, 0)
	if err != nil {
		return i, err
	}
	defer de.Close()
	provisorio := caminho + ".parte"
	f, err := os.OpenFile(provisorio, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return i, err
	}
	resumo := sha256.New()
	_, err = io.Copy(io.MultiWriter(f, resumo), de)
	if err == nil {
		err = f.Sync()
	}
	err = errors.Join(err, f.Close())
	if err == nil && hex.EncodeToString(resumo.Sum(nil)) != i.SHA256 {
		err = &Error{Code: "corrupted", Message: "o ficheiro não chegou inteiro"}
	}
	if err == nil {
		err = os.Rename(provisorio, caminho)
	}
	if err != nil {
		os.Remove(provisorio)
	}
	return i, err
}
