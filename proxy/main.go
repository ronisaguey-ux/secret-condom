// sc-proxy — the same pipe as `sc proxy`, in Go, for people who want a binary.
//
// It holds nothing at rest. The Argon2id+AEAD vault is Python's job, so on startup
// this process connects to the resolver socket that `sc proxy --resolver` serves,
// asks it for the real key per request, and lets the answer go out of scope.
//
// Protocol, deliberately trivial: connect to the Unix socket, write the dummy key
// and a newline, read back "OK <real>\n" or "ERR <reason>\n".
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type entry struct {
	TS      float64 `json:"ts"`
	Event   string  `json:"event"`
	Service string  `json:"service,omitempty"`
	Host    string  `json:"host,omitempty"`
	Method  string  `json:"method,omitempty"`
	Status  int     `json:"status,omitempty"`
	MS      int64   `json:"ms,omitempty"`
	Bytes   int     `json:"bytes,omitempty"`
	Dummy   string  `json:"dummy,omitempty"`
	Reason  string  `json:"reason,omitempty"`
}

type proxy struct {
	resolver string
	allow    []string
	allowAny bool
	audit    *os.File
}

func (p *proxy) log(e entry) {
	if p.audit == nil {
		return
	}
	e.TS = float64(time.Now().UnixNano()) / 1e9
	if line, err := json.Marshal(e); err == nil {
		p.audit.Write(append(line, '\n'))
	}
}

// lookup asks the broker for the real key. Nothing is cached: a revoke has to take
// effect on the next request, not on the next restart.
func (p *proxy) lookup(dummy string) (string, error) {
	conn, err := net.DialTimeout("unix", p.resolver, 2*time.Second)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := fmt.Fprintf(conn, "%s\n", dummy); err != nil {
		return "", err
	}
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		return "", err
	}
	line = strings.TrimRight(line, "\n")
	if strings.HasPrefix(line, "OK ") {
		return strings.TrimPrefix(line, "OK "), nil
	}
	return "", fmt.Errorf("broker refused: %s", strings.TrimPrefix(line, "ERR "))
}

func (p *proxy) destinationAllowed(host string) bool {
	if p.allowAny {
		return true
	}
	host = strings.ToLower(host)
	for _, allowed := range p.allow {
		if host == allowed || strings.HasSuffix(host, "."+allowed) {
			return true
		}
	}
	return false
}

func (p *proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	target := strings.TrimPrefix(r.URL.Path, "/")
	if target == "" {
		http.Error(w, `{"error":"path must be the destination"}`, http.StatusBadRequest)
		return
	}
	if !strings.Contains(target, "://") {
		target = "https://" + target
	}
	destination, err := url.Parse(target)
	if err != nil || destination.Host == "" {
		http.Error(w, `{"error":"unparseable destination"}`, http.StatusBadRequest)
		return
	}
	if !p.destinationAllowed(destination.Hostname()) {
		p.log(entry{Event: "deny", Reason: "destination not allowed", Host: destination.Hostname()})
		http.Error(w, `{"error":"destination not on the allowlist"}`, http.StatusForbidden)
		return
	}

	auth := r.Header.Get("Authorization")
	dummy := strings.TrimSpace(strings.TrimPrefix(auth, "Bearer "))
	if !strings.HasPrefix(dummy, "sc_FK_") {
		http.Error(w, `{"error":"send Authorization: Bearer sc_FK_..."}`, http.StatusUnauthorized)
		return
	}
	real, err := p.lookup(dummy)
	if err != nil {
		p.log(entry{Event: "deny", Reason: "unknown or revoked dummy", Dummy: prefix(dummy)})
		http.Error(w, `{"error":"that dummy key is unknown or revoked"}`, http.StatusForbidden)
		return
	}

	outgoing := r.Clone(r.Context())
	outgoing.URL = destination
	outgoing.RequestURI = ""
	outgoing.Host = destination.Host
	outgoing.Header.Set("Authorization", "Bearer "+real)
	outgoing.Header.Del("X-Forwarded-For")

	started := time.Now()
	response, err := http.DefaultTransport.RoundTrip(outgoing)
	if err != nil {
		p.log(entry{Event: "error", Host: destination.Hostname(), Reason: err.Error()})
		http.Error(w, `{"error":"upstream request failed"}`, http.StatusBadGateway)
		return
	}
	defer response.Body.Close()

	body, _ := io.ReadAll(response.Body)
	for key, values := range response.Header {
		for _, value := range values {
			w.Header().Add(key, value)
		}
	}
	w.WriteHeader(response.StatusCode)
	w.Write(body)

	p.log(entry{Event: "forward", Host: destination.Hostname(), Method: r.Method,
		Status: response.StatusCode, MS: time.Since(started).Milliseconds(),
		Bytes: len(body), Dummy: prefix(dummy)})
}

func prefix(dummy string) string {
	if len(dummy) > 12 {
		return dummy[:12]
	}
	return dummy
}

func main() {
	port := flag.Int("port", 8088, "loopback port")
	resolver := flag.String("resolver", "", "path to the broker Unix socket")
	allow := flag.String("allow", "", "comma-separated allowlist of destination hosts")
	allowAny := flag.Bool("allow-any", false, "forward to every destination (testing only)")
	flag.Parse()

	if *resolver == "" {
		*resolver = filepath.Join(os.Getenv("HOME"), ".secret-condom", "resolver.sock")
	}
	if _, err := os.Stat(*resolver); err != nil {
		log.Fatalf("resolver socket %s is not there; start `sc proxy --resolver %s`", *resolver, *resolver)
	}

	p := &proxy{resolver: *resolver, allowAny: *allowAny}
	if *allow != "" {
		for _, host := range strings.Split(*allow, ",") {
			if trimmed := strings.TrimSpace(host); trimmed != "" {
				p.allow = append(p.allow, strings.ToLower(trimmed))
			}
		}
	}
	if len(p.allow) == 0 && !*allowAny {
		log.Fatal("no allowlist: pass --allow host1,host2 (or --allow-any for testing)")
	}
	if home, err := os.UserHomeDir(); err == nil {
		path := filepath.Join(home, ".secret-condom", "audit.log")
		os.MkdirAll(filepath.Dir(path), 0o700)
		if handle, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600); err == nil {
			p.audit = handle
		}
	}

	address := fmt.Sprintf("127.0.0.1:%d", *port)
	log.Printf("sc-proxy on http://%s (resolver %s)", address, p.resolver)
	if err := http.ListenAndServe(address, p); err != nil {
		log.Fatal(err)
	}
}
