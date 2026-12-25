// Package probe provides a small, dependency-free HTTP endpoint prober with
// per-phase timing, status expectations and bounded-concurrency batch checks.
package probe

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// DefaultMaxBodyBytes caps the number of response body bytes read per attempt.
const DefaultMaxBodyBytes int64 = 10 << 20 // 10 MiB

// Options configures a single probe or a batch of probes.
type Options struct {
	Method             string
	Headers            http.Header
	Body               string
	Timeout            time.Duration
	FollowRedirects    bool
	InsecureSkipVerify bool
	Retries            int           // additional attempts after the first
	RetryDelay         time.Duration // delay between attempts
	ExpectStatus       string        // e.g. "200", "2xx,302", "200-204"; empty accepts any status
	MaxBodyBytes       int64         // 0 uses DefaultMaxBodyBytes
}

// Timing holds elapsed durations for the phases of a single HTTP attempt.
type Timing struct {
	DNS      time.Duration `json:"dns"`
	Connect  time.Duration `json:"connect"`
	TLS      time.Duration `json:"tls"`
	FirstByte time.Duration `json:"first_byte"`
	Total    time.Duration `json:"total"`
}

// Result is the outcome of probing one URL.
type Result struct {
	URL         string    `json:"url"`
	FinalURL    string    `json:"final_url,omitempty"`
	Method      string    `json:"method"`
	StatusCode  int       `json:"status_code"`
	StatusOK    bool      `json:"status_ok"`
	OK          bool      `json:"ok"`
	Error       string    `json:"error,omitempty"`
	Attempts    int       `json:"attempts"`
	Redirects   int       `json:"redirects"`
	RemoteAddr  string    `json:"remote_addr,omitempty"`
	TLSVersion  string    `json:"tls_version,omitempty"`
	CipherSuite string    `json:"tls_cipher_suite,omitempty"`
	ContentType string    `json:"content_type,omitempty"`
	Bytes       int64     `json:"bytes"`
	Truncated   bool      `json:"truncated,omitempty"`
	Timing      Timing    `json:"timing"`
	Timestamp   time.Time `json:"timestamp"`
}

// StatusMatcher reports whether an HTTP status code meets an expectation.
type StatusMatcher func(int) bool

// ParseExpect compiles a comma-separated status specification. Each token may
// be an exact code ("200"), a class ("2xx", "3xx"), a range ("200-299"), or
// "*". An empty specification accepts any status code.
func ParseExpect(spec string) (StatusMatcher, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return func(int) bool { return true }, nil
	}
	var matchers []StatusMatcher
	for _, raw := range strings.Split(spec, ",") {
		token := strings.ToLower(strings.TrimSpace(raw))
		if token == "" {
			return nil, fmt.Errorf("empty status token in %q", spec)
		}
		switch {
		case token == "*":
			return func(int) bool { return true }, nil
		case len(token) == 3 && token[1] == 'x' && token[2] == 'x' && token[0] >= '1' && token[0] <= '5':
			class := int(token[0] - '0')
			matchers = append(matchers, func(code int) bool {
				return code >= class*100 && code < (class+1)*100
			})
		case strings.Contains(token, "-"):
			parts := strings.Split(token, "-")
			if len(parts) != 2 {
				return nil, fmt.Errorf("invalid status range %q", raw)
			}
			lo, err := strconv.Atoi(parts[0])
			if err != nil {
				return nil, fmt.Errorf("invalid status range %q: %w", raw, err)
			}
			hi, err := strconv.Atoi(parts[1])
			if err != nil {
				return nil, fmt.Errorf("invalid status range %q: %w", raw, err)
			}
			if lo < 100 || hi > 599 || lo > hi {
				return nil, fmt.Errorf("status range %q out of bounds", raw)
			}
			matchers = append(matchers, func(code int) bool { return code >= lo && code <= hi })
		default:
			code, err := strconv.Atoi(token)
			if err != nil || code < 100 || code > 599 {
				return nil, fmt.Errorf("invalid status code %q", raw)
			}
			matchers = append(matchers, func(got int) bool { return got == code })
		}
	}
	return func(code int) bool {
		for _, m := range matchers {
			if m(code) {
				return true
			}
		}
		return false
	}, nil
}

// NormalizeURL adds an http:// scheme when the target has none and validates it.
func NormalizeURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", errors.New("empty URL")
	}
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("invalid URL %q: %w", raw, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", fmt.Errorf("unsupported scheme %q in %q", u.Scheme, raw)
	}
	if u.Host == "" {
		return "", fmt.Errorf("missing host in %q", raw)
	}
	return u.String(), nil
}

type traceState struct {
	mu               sync.Mutex
	dnsStart         time.Time
	dns              time.Duration
	connectStart     time.Time
	connect          time.Duration
	tlsStart         time.Time
	tls              time.Duration
	firstByte        time.Duration
	remoteAddr       string
	gotFirstByteTime time.Time
}

func newTrace(ctx context.Context, state *traceState) context.Context {
	trace := &httptrace.ClientTrace{
		DNSStart: func(httptrace.DNSStartInfo) {
			state.mu.Lock()
			state.dnsStart = time.Now()
			state.mu.Unlock()
		},
		DNSDone: func(httptrace.DNSDoneInfo) {
			state.mu.Lock()
			if !state.dnsStart.IsZero() {
				state.dns = time.Since(state.dnsStart)
			}
			state.mu.Unlock()
		},
		ConnectStart: func(string, string) {
			state.mu.Lock()
			state.connectStart = time.Now()
			state.mu.Unlock()
		},
		ConnectDone: func(string, string, error) {
			state.mu.Lock()
			if !state.connectStart.IsZero() {
				state.connect = time.Since(state.connectStart)
			}
			state.mu.Unlock()
		},
		TLSHandshakeStart: func() {
			state.mu.Lock()
			state.tlsStart = time.Now()
			state.mu.Unlock()
		},
		TLSHandshakeDone: func(tls.ConnectionState, error) {
			state.mu.Lock()
			if !state.tlsStart.IsZero() {
				state.tls = time.Since(state.tlsStart)
			}
			state.mu.Unlock()
		},
		GotConn: func(info httptrace.GotConnInfo) {
			state.mu.Lock()
			if info.Conn != nil && info.Conn.RemoteAddr() != nil {
				state.remoteAddr = info.Conn.RemoteAddr().String()
			}
			state.mu.Unlock()
		},
		GotFirstResponseByte: func() {
			state.mu.Lock()
			state.gotFirstByteTime = time.Now()
			state.mu.Unlock()
		},
	}
	return httptrace.WithClientTrace(ctx, trace)
}

// Do probes a single URL and returns its result. It never returns an error for
// transport or status failures; those are recorded in Result. Only invalid
// options or an invalid URL produce a non-nil error.
func Do(ctx context.Context, rawURL string, opts Options) (Result, error) {
	target, err := NormalizeURL(rawURL)
	if err != nil {
		return Result{}, err
	}
	match, err := ParseExpect(opts.ExpectStatus)
	if err != nil {
		return Result{}, err
	}
	method := strings.ToUpper(strings.TrimSpace(opts.Method))
	if method == "" {
		method = http.MethodGet
	}
	limit := opts.MaxBodyBytes
	if limit <= 0 {
		limit = DefaultMaxBodyBytes
	}
	retries := opts.Retries
	if retries < 0 {
		retries = 0
	}
	delay := opts.RetryDelay
	if delay < 0 {
		delay = 0
	}

	transport := &http.Transport{
		DisableKeepAlives:   true, // each attempt gets fresh DNS/connect/TLS phases
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: opts.InsecureSkipVerify}, //nolint:gosec // explicitly opt-in
		ForceAttemptHTTP2:   true,
		MaxIdleConnsPerHost: 0,
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{Transport: transport}
	if !opts.FollowRedirects {
		client.CheckRedirect = func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}
	}

	result := Result{
		URL:       target,
		Method:    method,
		Timestamp: time.Now().UTC(),
	}

	for attempt := 0; attempt <= retries; attempt++ {
		if err := ctx.Err(); err != nil {
			result.Error = err.Error()
			result.OK = false
			return result, nil
		}
		result.Attempts++

		state := &traceState{}
		attemptCtx := newTrace(ctx, state)
		if opts.Timeout > 0 {
			var cancel context.CancelFunc
			attemptCtx, cancel = context.WithTimeout(attemptCtx, opts.Timeout)
			req, err := http.NewRequestWithContext(attemptCtx, method, target, strings.NewReader(opts.Body))
			if err != nil {
				cancel()
				result.Error = err.Error()
				return result, nil
			}
			result = execute(ctx, client, req, target, method, opts, limit, match, state, cancel)
			if result.OK || attempt >= retries || ctx.Err() != nil {
				return result, nil
			}
			if !sleep(ctx, delay) {
				result.Error = ctx.Err().Error()
				return result, nil
			}
			continue
		}

		req, err := http.NewRequestWithContext(attemptCtx, method, target, strings.NewReader(opts.Body))
		if err != nil {
			result.Error = err.Error()
			return result, nil
		}
		result = execute(ctx, client, req, target, method, opts, limit, match, state, nil)
		if result.OK || attempt >= retries || ctx.Err() != nil {
			return result, nil
		}
		if !sleep(ctx, delay) {
			result.Error = ctx.Err().Error()
			return result, nil
		}
	}
	return result, nil
}

func execute(
	ctx context.Context,
	client *http.Client,
	req *http.Request,
	target, method string,
	opts Options,
	limit int64,
	match StatusMatcher,
	state *traceState,
	cancel context.CancelFunc,
) Result {
	for key, values := range opts.Headers {
		for _, value := range values {
			req.Header.Add(key, value)
		}
	}

	redirects := 0
	if opts.FollowRedirects {
		client.CheckRedirect = func(*http.Request, []*http.Request) error {
			redirects++
			if redirects > 10 {
				return fmt.Errorf("stopped after 10 redirects")
			}
			return nil
		}
	}

	start := time.Now()
	resp, err := client.Do(req)
	state.mu.Lock()
	timing := Timing{
		DNS:       state.dns,
		Connect:   state.connect,
		TLS:       state.tls,
		FirstByte: time.Since(start),
		Total:     time.Since(start),
	}
	if !state.gotFirstByteTime.IsZero() {
		timing.FirstByte = state.gotFirstByteTime.Sub(start)
	}
	remoteAddr := state.remoteAddr
	state.mu.Unlock()
	if cancel != nil {
		cancel()
	}

	res := Result{
		URL:        target,
		FinalURL:   target,
		Method:     method,
		Timestamp:  time.Now().UTC(),
		Redirects:  redirects,
		RemoteAddr: remoteAddr,
		Timing:     timing,
	}
	if err != nil {
		res.Error = err.Error()
		return res
	}

	n, copyErr := io.Copy(io.Discard, io.LimitReader(resp.Body, limit+1))
	resp.Body.Close()
	res.Bytes = n
	res.Truncated = n > limit
	if res.Truncated {
		res.Bytes = limit
	}
	res.StatusCode = resp.StatusCode
	res.FinalURL = resp.Request.URL.String()
	res.ContentType = resp.Header.Get("Content-Type")
	if resp.TLS != nil {
		res.TLSVersion = tls.VersionName(resp.TLS.Version)
		res.CipherSuite = tls.CipherSuiteName(resp.TLS.CipherSuite)
	}
	res.StatusOK = match(resp.StatusCode)
	if copyErr != nil {
		res.Error = copyErr.Error()
	}
	res.OK = res.StatusOK && res.Error == ""
	return res
}

func sleep(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

// RunMany probes all URLs with bounded concurrency and returns results in the
// same order as the input slice.
func RunMany(ctx context.Context, urls []string, opts Options, concurrency int) []Result {
	results := make([]Result, len(urls))
	if concurrency < 1 {
		concurrency = 1
	}
	if len(urls) == 0 {
		return results
	}
	if concurrency > len(urls) {
		concurrency = len(urls)
	}

	jobs := make(chan int)
	var wg sync.WaitGroup
	wg.Add(concurrency)
	for worker := 0; worker < concurrency; worker++ {
		go func() {
			defer wg.Done()
			for i := range jobs {
				res, err := Do(ctx, urls[i], opts)
				if err != nil {
					res = Result{
						URL:       urls[i],
						Method:    strings.ToUpper(opts.Method),
						OK:        false,
						Error:     err.Error(),
						Timestamp: time.Now().UTC(),
					}
					if res.Method == "" {
						res.Method = http.MethodGet
					}
				}
				results[i] = res
			}
		}()
	}
	for i := range urls {
		jobs <- i
	}
	close(jobs)
	wg.Wait()
	return results
}
