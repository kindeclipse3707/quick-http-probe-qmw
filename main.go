// Command quick-http-probe-qmw is a fast, dependency-free HTTP endpoint
// prober with phase timings, status expectations, retries and batch mode.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/Lauren-Xia/quick-http-probe-qmw/probe"
)

const usage = `quick-http-probe-qmw - quick HTTP endpoint health & latency probe

Usage:
  qhp [flags] <url> [url ...]
  qhp [flags] --file urls.txt

Flags:
  -X, -method string     HTTP method (default GET)
  -H, -header string     Request header "Key: Value" (repeatable)
  -d, -data string       Request body
  -t, -timeout duration  Per-attempt timeout (default 5s)
  -expect string         Acceptable status codes: "200", "2xx,302", "200-204", "*"
  -follow                Follow redirects (default: report the first response)
  -k, -insecure          Skip TLS certificate verification
  -retries int           Additional attempts on failure (default 0)
  -retry-delay duration  Delay between retries (default 200ms)
  -concurrency int       Max parallel targets in batch mode (default 4)
  -max-body bytes        Max response body bytes read (default 10485760)
  -file string           Read target URLs from a file (one per line; '-' for stdin)
  -format string         Output format: text or json (default text)
  -o, -output string     Write output to a file instead of stdout
  -q, -quiet             Only print the final one-line summary
  -h, -help              Show this help

Exit codes:
  0  all targets healthy
  1  at least one target failed
  2  invalid invocation
`

type headerFlags []string

func (h *headerFlags) String() string { return strings.Join(*h, ", ") }
func (h *headerFlags) Set(value string) error {
	if !strings.Contains(value, ":") {
		return fmt.Errorf("header %q must be in \"Key: Value\" form", value)
	}
	*h = append(*h, value)
	return nil
}

type config struct {
	urls        []string
	opts        probe.Options
	concurrency int
	format      string
	output      string
	quiet       bool
}

func parseArgs(args []string, stdin io.Reader) (config, error) {
	var cfg config
	var headers headerFlags
	var method, body, expect, file, output, format string
	var timeout, retryDelay time.Duration
	var insecure, follow, quiet bool
	var retries, concurrency int
	var maxBody int64

	fs := flag.NewFlagSet("qhp", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&method, "method", http.MethodGet, "")
	fs.StringVar(&method, "X", http.MethodGet, "")
	fs.Var(&headers, "H", "")
	fs.Var(&headers, "header", "")
	fs.StringVar(&body, "data", "", "")
	fs.StringVar(&body, "d", "", "")
	fs.DurationVar(&timeout, "timeout", 5*time.Second, "")
	fs.DurationVar(&timeout, "t", 5*time.Second, "")
	fs.StringVar(&expect, "expect", "2xx", "")
	fs.BoolVar(&follow, "follow", false, "")
	fs.BoolVar(&insecure, "insecure", false, "")
	fs.BoolVar(&insecure, "k", false, "")
	fs.IntVar(&retries, "retries", 0, "")
	fs.DurationVar(&retryDelay, "retry-delay", 200*time.Millisecond, "")
	fs.IntVar(&concurrency, "concurrency", 4, "")
	fs.Int64Var(&maxBody, "max-body", probe.DefaultMaxBodyBytes, "")
	fs.StringVar(&file, "file", "", "")
	fs.StringVar(&format, "format", "text", "")
	fs.StringVar(&output, "output", "", "")
	fs.StringVar(&output, "o", "", "")
	fs.BoolVar(&quiet, "quiet", false, "")
	fs.BoolVar(&quiet, "q", false, "")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return cfg, flag.ErrHelp
		}
		return cfg, err
	}
	if format != "text" && format != "json" {
		return cfg, fmt.Errorf("unsupported format %q (want text or json)", format)
	}
	if concurrency < 1 {
		return cfg, errors.New("concurrency must be >= 1")
	}
	if retries < 0 {
		return cfg, errors.New("retries must be >= 0")
	}
	if timeout < 0 {
		return cfg, errors.New("timeout must be >= 0")
	}
	if _, err := probe.ParseExpect(expect); err != nil {
		return cfg, err
	}

	hdrs := make(http.Header)
	for _, raw := range headers {
		parts := strings.SplitN(raw, ":", 2)
		key := strings.TrimSpace(parts[0])
		if key == "" {
			return cfg, fmt.Errorf("empty header name in %q", raw)
		}
		hdrs.Add(key, strings.TrimSpace(parts[1]))
	}

	cfg.urls = append(cfg.urls, fs.Args()...)
	if file != "" {
		var r io.Reader
		if file == "-" {
			r = stdin
		} else {
			f, err := os.Open(file)
			if err != nil {
				return cfg, fmt.Errorf("open URL file: %w", err)
			}
			defer f.Close()
			r = f
		}
		scanner := bufio.NewScanner(r)
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			cfg.urls = append(cfg.urls, line)
		}
		if err := scanner.Err(); err != nil {
			return cfg, fmt.Errorf("read URL file: %w", err)
		}
	}
	if len(cfg.urls) == 0 {
		return cfg, errors.New("no target URLs provided")
	}

	cfg.opts = probe.Options{
		Method:             method,
		Headers:            hdrs,
		Body:               body,
		Timeout:            timeout,
		FollowRedirects:    follow,
		InsecureSkipVerify: insecure,
		Retries:            retries,
		RetryDelay:         retryDelay,
		ExpectStatus:       expect,
		MaxBodyBytes:       maxBody,
	}
	cfg.concurrency = concurrency
	cfg.format = format
	cfg.output = output
	cfg.quiet = quiet
	return cfg, nil
}

func writeText(w io.Writer, results []probe.Result, quiet bool) error {
	if quiet {
		passed, failed := summarize(results)
		_, err := fmt.Fprintf(w, "probed %d target(s): %d ok, %d failed\n", len(results), passed, failed)
		return err
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	if _, err := fmt.Fprintln(tw, "STATUS\tCODE\tDNS\tCONNECT\tTLS\tTTFB\tTOTAL\tBYTES\tURL / ERROR"); err != nil {
		return err
	}
	for _, r := range results {
		state := "OK"
		if !r.OK {
			state = "FAIL"
		}
		code := "-"
		if r.StatusCode > 0 {
			code = fmt.Sprintf("%d", r.StatusCode)
		}
		errText := r.Error
		if errText == "" {
			errText = r.FinalURL
		}
		if _, err := fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%d\t%s\n",
			state, code,
			r.Timing.DNS.Round(time.Microsecond),
			r.Timing.Connect.Round(time.Microsecond),
			r.Timing.TLS.Round(time.Microsecond),
			r.Timing.FirstByte.Round(time.Microsecond),
			r.Timing.Total.Round(time.Microsecond),
			r.Bytes, errText,
		); err != nil {
			return err
		}
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	passed, failed := summarize(results)
	_, err := fmt.Fprintf(w, "\nprobed %d target(s): %d ok, %d failed\n", len(results), passed, failed)
	return err
}

func writeJSON(w io.Writer, results []probe.Result, quiet bool) error {
	passed, failed := summarize(results)
	payload := struct {
		Total  int             `json:"total"`
		Passed int             `json:"passed"`
		Failed int             `json:"failed"`
		Quiet  bool            `json:"quiet,omitempty"`
		Result []probe.Result  `json:"results,omitempty"`
	}{
		Total:  len(results),
		Passed: passed,
		Failed: failed,
		Quiet:  quiet,
	}
	if !quiet {
		payload.Result = results
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(payload)
}

func summarize(results []probe.Result) (passed, failed int) {
	for _, r := range results {
		if r.OK {
			passed++
		} else {
			failed++
		}
	}
	return passed, failed
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	cfg, err := parseArgs(args, stdin)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			_, _ = io.WriteString(stdout, usage)
			return 0
		}
		_, _ = fmt.Fprintf(stderr, "qhp: %v\n\n%s", err, usage)
		return 2
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	results := probe.RunMany(ctx, cfg.urls, cfg.opts, cfg.concurrency)

	var out io.Writer = stdout
	if cfg.output != "" {
		f, err := os.Create(cfg.output)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "qhp: create output: %v\n", err)
			return 2
		}
		defer f.Close()
		out = f
	}
	if cfg.format == "json" {
		err = writeJSON(out, results, cfg.quiet)
	} else {
		err = writeText(out, results, cfg.quiet)
	}
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "qhp: write output: %v\n", err)
		return 2
	}
	if _, failed := summarize(results); failed > 0 {
		return 1
	}
	return 0
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}
