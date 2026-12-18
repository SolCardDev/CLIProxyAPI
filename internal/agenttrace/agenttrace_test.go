package agenttrace

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
)

func newEngine(s *Sink, handler gin.HandlerFunc) *gin.Engine {
	gin.SetMode(gin.TestMode)
	engine := gin.New()
	engine.Use(Middleware(s))
	auth := func(c *gin.Context) {
		if key := strings.TrimPrefix(c.GetHeader("Authorization"), "Bearer "); key != "" {
			c.Set("userApiKey", key)
		}
	}
	engine.POST("/v1/messages", auth, handler)
	engine.POST("/v1/messages/count_tokens", auth, handler)
	return engine
}

func serve(engine *gin.Engine, body string, headers map[string]string, local string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/v1/messages", strings.NewReader(body))
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	if local != "" {
		addr, _ := net.ResolveTCPAddr("tcp", local)
		req = req.WithContext(context.WithValue(req.Context(), http.LocalAddrContextKey, addr))
	}
	rec := httptest.NewRecorder()
	engine.ServeHTTP(rec, req)
	return rec
}

func next(t *testing.T, s *Sink) Record {
	t.Helper()
	select {
	case r := <-s.queue:
		return r
	default:
		t.Fatal("no record queued")
		return Record{}
	}
}

func TestRecordsStreamedExchangeWithCallerNameAndNoCredentials(t *testing.T) {
	s := NewSink("http://unused", map[string]string{"secret-lens-key": "lens-prod"}, "127.0.0.2:8317")
	var seenIdentity string
	engine := newEngine(s, func(c *gin.Context) {
		seenIdentity = c.GetHeader("Tailscale-User-Login")
		_, _ = io.ReadAll(c.Request.Body)
		c.Header("Content-Type", "text/event-stream")
		c.Status(http.StatusOK)
		for _, chunk := range []string{"event: a\n\n", "event: b\n\n"} {
			_, _ = c.Writer.WriteString(chunk)
			c.Writer.Flush()
		}
	})

	rec := serve(engine, `{"model":"m"}`, map[string]string{
		"Authorization":            "Bearer secret-lens-key",
		"X-Claude-Code-Session-Id": "sess-1",
		"Tailscale-User-Login":     "forged@example.com",
	}, "10.0.0.5:8317")

	if rec.Body.String() != "event: a\n\nevent: b\n\n" {
		t.Fatalf("client body changed: %q", rec.Body.String())
	}
	if seenIdentity != "" {
		t.Fatalf("identity header reached the handler: %q", seenIdentity)
	}
	r := next(t, s)
	if r.Caller != "key:lens-prod" || r.Status != 200 || r.Path != "/v1/messages" {
		t.Fatalf("unexpected record: %+v", r)
	}
	if string(r.Request) != `{"model":"m"}` || string(r.Response) != "event: a\n\nevent: b\n\n" || r.ResponseContentType != "text/event-stream" {
		t.Fatalf("bodies not captured: %q %q", r.Request, r.Response)
	}
	if r.Headers["X-Claude-Code-Session-Id"] != "sess-1" || len(r.Headers) != 1 {
		t.Fatalf("headers not allowlisted: %v", r.Headers)
	}
	encoded, _ := json.Marshal(r)
	if bytes.Contains(encoded, []byte("secret-lens-key")) {
		t.Fatal("client key leaked into the record")
	}
}

func TestTrustsTailnetIdentityOnlyFromServeProxyAddress(t *testing.T) {
	s := NewSink("http://unused", nil, "127.0.0.2:8317")
	engine := newEngine(s, func(c *gin.Context) { c.Status(http.StatusOK) })

	serve(engine, "{}", map[string]string{"Authorization": "Bearer tailnet", "Tailscale-User-Login": "victor@infracard.co"}, "127.0.0.2:8317")
	serve(engine, "{}", map[string]string{"Authorization": "Bearer tailnet", "X-Forwarded-For": "100.64.0.7"}, "127.0.0.2:8317")
	serve(engine, "{}", map[string]string{"Authorization": "Bearer tailnet", "Tailscale-User-Login": "victor@infracard.co"}, "127.0.0.1:8317")

	for _, want := range []string{"tailnet:victor@infracard.co", "tailnet:100.64.0.7"} {
		if got := next(t, s).Caller; got != want {
			t.Fatalf("caller = %q, want %q", got, want)
		}
	}
	if got := next(t, s).Caller; !strings.HasPrefix(got, "key:sha256:") {
		t.Fatalf("untrusted address kept identity: %q", got)
	}
}

func TestSkipsUnauthenticatedAndUntracedRequests(t *testing.T) {
	s := NewSink("http://unused", nil, "")
	engine := newEngine(s, func(c *gin.Context) { c.Status(http.StatusUnauthorized) })
	serve(engine, "{}", nil, "")
	req := httptest.NewRequest(http.MethodPost, "/v1/messages/count_tokens", strings.NewReader("{}"))
	req.Header.Set("Authorization", "Bearer k")
	engine.ServeHTTP(httptest.NewRecorder(), req)
	if len(s.queue) != 0 {
		t.Fatalf("queued %d records", len(s.queue))
	}
}

func TestCapsCapturedBodies(t *testing.T) {
	s := NewSink("http://unused", nil, "")
	big := strings.Repeat("x", maxBodyBytes+10)
	engine := newEngine(s, func(c *gin.Context) {
		_, _ = io.ReadAll(c.Request.Body)
		c.String(http.StatusOK, "ok")
	})
	serve(engine, big, map[string]string{"Authorization": "Bearer k"}, "")
	r := next(t, s)
	if len(r.Request) != maxBodyBytes || !r.RequestTruncated || r.ResponseTruncated {
		t.Fatalf("request len %d truncated %v", len(r.Request), r.RequestTruncated)
	}
}

func TestEnqueueDropsInsteadOfBlocking(t *testing.T) {
	s := NewSink("http://unused", nil, "")
	done := make(chan struct{})
	go func() {
		for i := 0; i < maxQueued+5; i++ {
			s.Enqueue(Record{})
		}
		s.Enqueue(Record{Request: make([]byte, maxQueuedBytes+1)})
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Enqueue blocked")
	}
	if got := s.dropped.Load(); got != 6 {
		t.Fatalf("dropped = %d, want 6", got)
	}
}

func TestPostsBatchesAndCountsFailures(t *testing.T) {
	var got []Record
	sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var batch []Record
		_ = json.NewDecoder(r.Body).Decode(&batch)
		got = append(got, batch...)
	}))
	defer sink.Close()
	s := NewSink(sink.URL, nil, "")
	s.Enqueue(Record{ID: "a", Request: []byte("req")})
	s.Enqueue(Record{ID: "b"})
	close(s.queue)
	s.run()
	if len(got) != 2 || string(got[0].Request) != "req" || s.sent.Load() != 2 || s.queuedBytes.Load() != 0 {
		t.Fatalf("got %+v sent %d queued %d", got, s.sent.Load(), s.queuedBytes.Load())
	}

	down := NewSink("http://127.0.0.1:1", nil, "")
	down.Enqueue(Record{ID: "c"})
	close(down.queue)
	down.run()
	if down.failed.Load() != 1 {
		t.Fatalf("failed = %d", down.failed.Load())
	}

	var out bytes.Buffer
	down.writeMetrics(&out)
	if !strings.Contains(out.String(), `"GatewaySendFailed":1`) || !strings.Contains(out.String(), `"Namespace":"ClaudeGateway/AgentTraces"`) {
		t.Fatalf("metrics line: %s", out.String())
	}
}

func TestStripsTailnetIdentityWhenTracingIsOff(t *testing.T) {
	seen := "unset"
	engine := newEngine(nil, func(c *gin.Context) { seen = c.GetHeader("Tailscale-User-Login") })
	serve(engine, "{}", map[string]string{"Tailscale-User-Login": "victor@infracard.co"}, "127.0.0.2:8317")
	if seen != "" {
		t.Fatalf("identity header reached the handler: %q", seen)
	}
}

func TestSplitsBatchesByBodyBytes(t *testing.T) {
	var sizes []int
	sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var batch []Record
		_ = json.NewDecoder(r.Body).Decode(&batch)
		sizes = append(sizes, len(batch))
	}))
	defer sink.Close()
	s := NewSink(sink.URL, nil, "")
	big := bytes.Repeat([]byte("x"), 5<<20)
	s.Enqueue(Record{ID: "a", Request: big})
	s.Enqueue(Record{ID: "b", Request: big})
	s.Enqueue(Record{ID: "c"})
	close(s.queue)
	s.run()
	if len(sizes) != 2 || sizes[0] != 1 || sizes[1] != 2 || s.queuedBytes.Load() != 0 {
		t.Fatalf("batch sizes %v, queued %d", sizes, s.queuedBytes.Load())
	}
}
