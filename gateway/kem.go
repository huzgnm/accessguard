// AccessGuard lab integration, 2026-12-14. GPL-3.0.
// Receive a snapshot of local decisions and emit one sanitized event per request.
package server

import (
	_ "embed"
	"encoding/json"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"
)

// The API uses the same file, so both sides classify a request identically.
//
//go:embed signatures.json
var signatureFile []byte
var signatures = map[string]*regexp.Regexp{}

// Rotate well before the event file becomes a disk problem.
const maxLog = 64 << 20

func unescape(s string) string {
	if out, err := url.QueryUnescape(s); err == nil {
		return out
	}
	return s
}

// inspect returns only a tag. The query string is never written to the event file.
func inspect(target string) string {
	if len(target) > 4096 {
		target = target[:4096]
	}
	text := unescape(unescape(target))
	path, _, _ := strings.Cut(text, "?")
	for _, tag := range []string{"sqli", "xss", "traversal"} {
		if signatures[tag].MatchString(text) {
			return tag
		}
	}
	if signatures["probe"].MatchString(path) {
		return "probe"
	}
	return ""
}

type snapshot struct {
	Blocked map[string]int64 `json:"blocked"`
}

var guard struct {
	sync.RWMutex
	state snapshot
}
var stream = make(chan map[string]any, 4096)

func init() {
	var raw map[string][]string
	if err := json.Unmarshal(signatureFile, &raw); err != nil {
		panic(err)
	}
	for tag, list := range raw {
		signatures[tag] = regexp.MustCompile("(?i)(?:" + strings.Join(list, ")|(?:") + ")")
	}
	go func() {
		for {
			raw, err := os.ReadFile("policy.json")
			var next snapshot
			if err == nil && json.Unmarshal(raw, &next) == nil {
				guard.Lock()
				guard.state = next
				guard.Unlock()
			}
			os.WriteFile("heartbeat", []byte(time.Now().UTC().Format(time.RFC3339)), 0600)
			time.Sleep(time.Second)
		}
	}()
	go writeEvents()
	go watchSites()
}

// writeEvents keeps the proxy running when the disk is full. The dashboard shows the
// overflow marker, so incomplete counts are visible.
func writeEvents() {
	var file *os.File
	var size int64
	for ev := range stream {
		line, err := json.Marshal(ev)
		if err != nil {
			continue
		}
		if file != nil && size > maxLog {
			file.Close()
			os.Rename("traffic.jsonl", "traffic.jsonl.1")
			file = nil
		}
		if file == nil {
			file, err = os.OpenFile("traffic.jsonl", os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
			if err != nil {
				file = nil
				os.WriteFile("overflow", []byte("telemetry dropped"), 0600)
				continue
			}
			size = 0
			if info, err := file.Stat(); err == nil {
				size = info.Size()
			}
		}
		n, err := file.Write(append(line, '\n'))
		size += int64(n)
		if err != nil {
			os.WriteFile("overflow", []byte("telemetry dropped"), 0600)
		}
	}
}

func observe(w http.ResponseWriter, r *http.Request) {
	ip, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		http.Error(w, "Invalid address", 400)
		return
	}
	if parsed := net.ParseIP(ip); parsed != nil {
		ip = parsed.String() // ::ffff:192.0.2.1 becomes 192.0.2.1, as in policy.json
	}
	host, _, err := net.SplitHostPort(r.Host)
	if err == nil {
		r.Host = host
	}
	r.Host = strings.ToLower(strings.TrimSuffix(r.Host, "."))
	active := current.Load()
	place, known := active.byName[r.Host]
	if behindFront(r) != known || (!known && r.Host != "localhost") {
		http.Error(w, "Unknown website", 404)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/_bProxy/") && r.URL.Path != "/_bProxy/credits" && r.URL.Path != "/_bProxy/verified" {
		http.NotFound(w, r)
		return
	}
	guard.RLock()
	until := guard.state.Blocked[ip]
	guard.RUnlock()
	action, signal, matched := "challenge", inspect(r.URL.RequestURI()), 0
	defer func() {
		path := r.URL.EscapedPath()
		if len(path) > 180 {
			path = path[:180]
		}
		select {
		case stream <- map[string]any{"ip": ip, "source": "proxy", "path": path, "site": r.Host, "method": r.Method, "decision": action, "signal": signal, "rule": matched, "ts": time.Now().Unix()}:
		default:
			os.WriteFile("overflow", []byte("telemetry dropped"), 0600)
		}
	}()
	if until > time.Now().Unix() {
		action = "block"
		http.Error(w, "AccessGuard: access restricted", http.StatusForbidden)
		return
	}
	for _, name := range []string{"X-Real-IP", "Proxy-Real-IP", "X-Forwarded-For", "Proxy-Tls-Fp", "Proxy-Tls-Name", "Forwarded"} {
		r.Header.Del(name)
	}
	if known && !place.Challenge {
		r = withLevel(r, -1)
	}
	if found := active.decide(r.Host, describe(r, ip)); found != nil {
		matched = found.ID
		switch found.Action {
		case "block":
			action = "block"
			http.Error(w, "AccessGuard: blocked by rule", http.StatusForbidden)
			return
		case "allow":
			r = withLevel(r, 0)
		case "challenge":
			r = withLevel(r, 2)
		case "captcha":
			r = withLevel(r, 3)
		}
		if found.Action == "allow" {
			middleware(w, r, &action)
			return
		}
	}
	if known && place.Protect && (signal == "sqli" || signal == "xss" || signal == "traversal") {
		action = "block"
		http.Error(w, "AccessGuard: request blocked", http.StatusForbidden)
		return
	}
	middleware(w, r, &action)
}
