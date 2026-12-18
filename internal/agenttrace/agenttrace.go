// Package agenttrace hands every model request and its response to a local sink (SolCard's trace-sync ingest
// sidecar, which redacts and stores them) without ever blocking or failing the proxied request.
package agenttrace

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/httpwire"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/logging"
	log "github.com/sirupsen/logrus"
)

const (
	maxBodyBytes   = 8 << 20
	maxQueuedBytes = 64 << 20
	maxQueued      = 1024
	maxBatch       = 8
	maxBatchBytes  = 8 << 20
	postTimeout    = 30 * time.Second
	metricInterval = time.Minute
)

var tracedPaths = map[string]bool{"/v1/messages": true, "/v1/responses": true, "/v1/chat/completions": true}

// Headers the sink may read; everything else, credentials included, never leaves the proxy.
var keptHeaders = []string{"Content-Encoding", "User-Agent", "X-Claude-Code-Session-Id", "Session_id", "Conversation_id"}

var identityHeaders = []string{"Tailscale-User-Login", "Tailscale-User-Name", "Tailscale-User-Profile-Pic"}

// Record is one proxied model request; byte slices travel base64-encoded.
type Record struct {
	ID                  string            `json:"id"`
	TraceID             string            `json:"trace_id,omitempty"`
	StartedAt           time.Time         `json:"started_at"`
	LatencyMs           int64             `json:"latency_ms"`
	Path                string            `json:"path"`
	Status              int               `json:"status"`
	Caller              string            `json:"caller"`
	Headers             map[string]string `json:"headers"`
	ResponseContentType string            `json:"response_content_type,omitempty"`
	Request             []byte            `json:"request"`
	RequestTruncated    bool              `json:"request_truncated,omitempty"`
	Response            []byte            `json:"response"`
	ResponseTruncated   bool              `json:"response_truncated,omitempty"`
}

// Sink queues records in memory, bounded by count and bytes, and posts them in batches from one goroutine.
type Sink struct {
	url         string
	client      *http.Client
	callers     map[string]string
	tailnetAddr string
	queue       chan Record
	queuedBytes atomic.Int64
	sent        atomic.Int64
	dropped     atomic.Int64
	failed      atomic.Int64
}

// FromEnv returns nil (tracing off) unless AGENT_TRACE_SINK_URL is set.
// AGENT_TRACE_CALLERS is "name=key,..." so stored traces name the caller, never its key;
// AGENT_TRACE_TAILNET_ADDR is the local address whose Tailscale identity headers are trusted.
func FromEnv() *Sink {
	url := strings.TrimSpace(os.Getenv("AGENT_TRACE_SINK_URL"))
	if url == "" {
		return nil
	}
	callers := map[string]string{}
	for _, pair := range strings.Split(os.Getenv("AGENT_TRACE_CALLERS"), ",") {
		if name, key, ok := strings.Cut(strings.TrimSpace(pair), "="); ok && name != "" && key != "" {
			callers[key] = name
		}
	}
	s := NewSink(url, callers, strings.TrimSpace(os.Getenv("AGENT_TRACE_TAILNET_ADDR")))
	go s.run()
	go s.reportMetrics(os.Stdout)
	return s
}

// NewSink builds a sink without starting its sender; FromEnv starts it.
func NewSink(url string, callers map[string]string, tailnetAddr string) *Sink {
	return &Sink{
		url:         url,
		client:      &http.Client{Timeout: postTimeout},
		callers:     callers,
		tailnetAddr: tailnetAddr,
		queue:       make(chan Record, maxQueued),
	}
}

// Middleware tees traced POST bodies into capped buffers and enqueues the record once the handler returns.
func Middleware(s *Sink) gin.HandlerFunc {
	return func(c *gin.Context) {
		// Tailscale serve's identity headers never reach an upstream, traced or not.
		login := c.Request.Header.Get("Tailscale-User-Login")
		for _, name := range identityHeaders {
			c.Request.Header.Del(name)
		}
		if s == nil || c.Request.Method != http.MethodPost || !tracedPaths[c.Request.URL.Path] {
			c.Next()
			return
		}
		tailnetCaller := s.tailnetCaller(c.Request, login)
		started := time.Now()
		request := &capBuffer{}
		if c.Request.Body != nil && c.Request.Body != http.NoBody {
			c.Request.Body = &teeBody{ReadCloser: c.Request.Body, buf: request}
		}
		writer := &teeWriter{ResponseWriter: c.Writer, buf: &capBuffer{}}
		c.Writer = writer
		c.Next()

		key := c.GetString("userApiKey")
		if key == "" {
			return
		}
		caller := tailnetCaller
		if caller == "" {
			caller = s.callerForKey(key)
		}
		headers := map[string]string{}
		for _, name := range keptHeaders {
			if value := c.Request.Header.Get(name); value != "" {
				headers[name] = value
			}
		}
		reqBody, reqTruncated := request.snapshot()
		respBody, respTruncated := writer.buf.snapshot()
		s.Enqueue(Record{
			ID:                  uuid.NewString(),
			TraceID:             logging.GetRequestID(c.Request.Context()),
			StartedAt:           started.UTC(),
			LatencyMs:           time.Since(started).Milliseconds(),
			Path:                c.Request.URL.Path,
			Status:              writer.Status(),
			Caller:              caller,
			Headers:             headers,
			ResponseContentType: writer.Header().Get("Content-Type"),
			Request:             reqBody,
			RequestTruncated:    reqTruncated,
			Response:            respBody,
			ResponseTruncated:   respTruncated,
		})
	}
}

// tailnetCaller returns the identity Tailscale serve injected, trusted only on the serve proxy's own listen address.
func (s *Sink) tailnetCaller(r *http.Request, login string) string {
	local, _ := r.Context().Value(http.LocalAddrContextKey).(net.Addr)
	if s.tailnetAddr == "" || local == nil || local.String() != s.tailnetAddr {
		return ""
	}
	if login != "" {
		return "tailnet:" + login
	}
	// Tagged nodes carry no user headers; the serve proxy still names the node's tailnet IP.
	first, _, _ := strings.Cut(r.Header.Get("X-Forwarded-For"), ",")
	if ip := strings.TrimSpace(first); ip != "" {
		return "tailnet:" + ip
	}
	return "tailnet"
}

func (s *Sink) callerForKey(key string) string {
	if name, ok := s.callers[key]; ok {
		return "key:" + name
	}
	sum := sha256.Sum256([]byte(key))
	return "key:sha256:" + hex.EncodeToString(sum[:6])
}

// Enqueue never blocks: a full queue or byte budget drops the record and counts it.
func (s *Sink) Enqueue(r Record) {
	size := r.size()
	if s.queuedBytes.Add(size) > maxQueuedBytes {
		s.queuedBytes.Add(-size)
		s.dropped.Add(1)
		return
	}
	select {
	case s.queue <- r:
	default:
		s.queuedBytes.Add(-size)
		s.dropped.Add(1)
	}
}

func (r Record) size() int64 { return int64(len(r.Request) + len(r.Response)) }

// run posts what is queued in batches of up to maxBatch records and maxBatchBytes of bodies.
func (s *Sink) run() {
	var batch []Record
	var batchBytes int64
	for r := range s.queue {
		if len(batch) > 0 && batchBytes+r.size() > maxBatchBytes {
			s.post(batch, batchBytes)
			batch, batchBytes = nil, 0
		}
		batch = append(batch, r)
		batchBytes += r.size()
		if len(batch) == maxBatch || len(s.queue) == 0 {
			s.post(batch, batchBytes)
			batch, batchBytes = nil, 0
		}
	}
}

func (s *Sink) post(batch []Record, size int64) {
	defer s.queuedBytes.Add(-size)
	body, err := json.Marshal(batch)
	if err == nil {
		var resp *http.Response
		resp, err = s.client.Post(s.url, "application/json", bytes.NewReader(body))
		if err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode >= 300 {
				err = fmt.Errorf("sink status %d", resp.StatusCode)
			}
		}
	}
	if err != nil {
		s.failed.Add(int64(len(batch)))
		log.Warnf("agent-trace: dropped %d records: %v", len(batch), err)
		return
	}
	s.sent.Add(int64(len(batch)))
}

// reportMetrics prints CloudWatch Embedded Metric Format lines; awslogs ships them and CloudWatch extracts the metrics.
func (s *Sink) reportMetrics(out io.Writer) {
	for range time.Tick(metricInterval) {
		s.writeMetrics(out)
	}
}

func (s *Sink) writeMetrics(out io.Writer) {
	sent, dropped, failed := s.sent.Swap(0), s.dropped.Swap(0), s.failed.Swap(0)
	line, _ := json.Marshal(map[string]any{
		"_aws": map[string]any{
			"Timestamp": time.Now().UnixMilli(),
			"CloudWatchMetrics": []any{map[string]any{
				"Namespace":  "ClaudeGateway/AgentTraces",
				"Dimensions": [][]string{{}},
				"Metrics": []any{
					map[string]string{"Name": "GatewaySent", "Unit": "Count"},
					map[string]string{"Name": "GatewayDropped", "Unit": "Count"},
					map[string]string{"Name": "GatewaySendFailed", "Unit": "Count"},
				},
			}},
		},
		"GatewaySent":       sent,
		"GatewayDropped":    dropped,
		"GatewaySendFailed": failed,
	})
	_, _ = fmt.Fprintln(out, string(line))
}

type capBuffer struct {
	mu        sync.Mutex
	buf       bytes.Buffer
	truncated bool
}

func (b *capBuffer) write(p []byte) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if room := maxBodyBytes - b.buf.Len(); len(p) > room {
		p = p[:room]
		b.truncated = true
	}
	b.buf.Write(p)
}

func (b *capBuffer) writeString(s string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if room := maxBodyBytes - b.buf.Len(); len(s) > room {
		s = s[:room]
		b.truncated = true
	}
	b.buf.WriteString(s)
}

func (b *capBuffer) snapshot() ([]byte, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Bytes(), b.truncated
}

type teeBody struct {
	io.ReadCloser
	buf *capBuffer
}

func (t *teeBody) Read(p []byte) (int, error) {
	n, err := t.ReadCloser.Read(p)
	t.buf.write(p[:n])
	return n, err
}

type teeWriter struct {
	gin.ResponseWriter
	buf *capBuffer
}

func (w *teeWriter) Write(p []byte) (int, error) {
	n, err := w.ResponseWriter.Write(p)
	w.buf.write(p[:n])
	return n, err
}

func (w *teeWriter) WriteString(s string) (int, error) {
	n, err := w.ResponseWriter.WriteString(s)
	w.buf.writeString(s[:n])
	return n, err
}

// FlushError keeps the transport's flush error visible to streaming handlers, like the fork's other writer wrappers.
func (w *teeWriter) FlushError() error { return httpwire.FlushResponse(w.ResponseWriter) }

// Unwrap lets http.ResponseController reach the connection's deadlines and flusher.
func (w *teeWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
