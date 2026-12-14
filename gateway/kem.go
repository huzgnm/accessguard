// KEMShield lab integration, 2026-12-14. GPL-3.0.
// Receive a snapshot of local decisions and emit one sanitized event per request.
package server

import (
	"encoding/json"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

type snapshot struct {
	Blocked map[string]int64 `json:"blocked"`
}

var guard struct {
	sync.RWMutex
	state snapshot
}
var stream = make(chan map[string]any, 4096)

func init() {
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
	go func() {
		file, err := os.OpenFile("traffic.jsonl", os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
		if err != nil {
			panic(err)
		}
		defer file.Close()
		enc := json.NewEncoder(file)
		for ev := range stream {
			if err := enc.Encode(ev); err != nil {
				panic(err)
			}
		}
	}()
}
func observe(w http.ResponseWriter, r *http.Request) {
	ip, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		http.Error(w, "Invalid address", 400)
		return
	}
	host, _, err := net.SplitHostPort(r.Host)
	if err == nil {
		r.Host = host
	}
	if r.Host != "localhost" {
		http.Error(w, "Local lab only", 404)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/_bProxy/") && r.URL.Path != "/_bProxy/credits" && r.URL.Path != "/_bProxy/verified" {
		http.NotFound(w, r)
		return
	}
	guard.RLock()
	until := guard.state.Blocked[ip]
	guard.RUnlock()
	action := "challenge"
	defer func() {
		path := r.URL.EscapedPath()
		if len(path) > 180 {
			path = path[:180]
		}
		select {
		case stream <- map[string]any{"ip": ip, "source": "proxy", "path": path, "site": r.Host, "method": r.Method, "decision": action, "ts": time.Now().Unix()}:
		default:
			os.WriteFile("overflow", []byte("telemetry dropped"), 0600)
		}
	}()
	if until > time.Now().Unix() {
		action = "block"
		http.Error(w, "KEMShield: access restricted", http.StatusForbidden)
		return
	}
	for _, name := range []string{"X-Real-IP", "Proxy-Real-IP", "X-Forwarded-For", "Proxy-Tls-Fp", "Proxy-Tls-Name", "Forwarded"} {
		r.Header.Del(name)
	}
	middleware(w, r, &action)
}
