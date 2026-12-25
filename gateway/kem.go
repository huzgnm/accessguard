// AccessGuard lab integration, 2026-12-14. GPL-3.0.
// Receive a snapshot of local decisions and emit one sanitized event per request.
package server

import (
	"context"
	_ "embed"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// The API uses the same file to classify requests in nginx logs.
//
//go:embed signatures.json
var signatureFile []byte

// Rotate well before the event file becomes a disk problem.
const maxLog = 64 << 20

// unescape decodes what it can. Go's own decoder rejects the whole text at the first
// malformed "%", which an attacker could use to hide the rest from inspection.
func unescape(s string) string {
	if !strings.ContainsAny(s, "%+") {
		return s
	}
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] == '+':
			out = append(out, ' ')
		case s[i] == '%' && i+2 < len(s):
			if v, err := strconv.ParseUint(s[i+1:i+3], 16, 8); err == nil {
				out = append(out, byte(v))
				i += 2
				continue
			}
			fallthrough
		default:
			out = append(out, s[i])
		}
	}
	return string(out)
}

type snapshot struct {
	Blocked map[string]int64 `json:"blocked"`
	Trusted map[string]int64 `json:"trusted"`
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
	loadModules(raw)
	loadPlaces()
	go sweepFlood()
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
	until, trusted := guard.state.Blocked[ip], guard.state.Trusted[ip] > time.Now().Unix()
	guard.RUnlock()
	action, signal, matched, over := "challenge", "", 0, ""
	from, status := locate(ip), 0
	defer func() {
		if action == "block" {
			status = http.StatusForbidden
		} else if status == 0 {
			status = http.StatusOK
		}
		path := r.URL.EscapedPath()
		if len(path) > 180 {
			path = path[:180]
		}
		select {
		case stream <- map[string]any{"ip": ip, "source": "proxy", "path": path, "site": r.Host, "method": r.Method, "decision": action, "signal": signal, "rule": matched, "limit": over, "country": from, "status": status, "ts": time.Now().Unix()}:
		default:
			os.WriteFile("overflow", []byte("telemetry dropped"), 0600)
		}
	}()
	if until > time.Now().Unix() || (!trusted && holding(flood.held, ip)) {
		action = "block"
		deny(w, r, ip, "Địa chỉ của bạn đang bị tạm chặn.")
		return
	}
	// The reverse proxy reports the backend's answer here, see register.
	r = r.WithContext(context.WithValue(r.Context(), statusKey, &status))
	for _, name := range []string{"X-Real-IP", "Proxy-Real-IP", "X-Forwarded-For", "Proxy-Tls-Fp", "Proxy-Tls-Name", "Forwarded"} {
		r.Header.Del(name)
	}
	if known && !place.Challenge {
		r = withLevel(r, -1)
	}
	if found := active.decide(r.Host, describe(r, ip, from)); found != nil {
		matched = found.ID
		switch found.Action {
		case "block":
			action = "block"
			deny(w, r, ip, "Quản trị viên không cho phép truy cập này.")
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
	found := dissect(r)
	var stop bool
	signal, stop = active.examine(&found)
	limited := known && place.Flood && !trusted
	if known && place.Protect && stop {
		action = "block"
		if limited && active.Limits.Attack.reached("attack", ip) {
			over = "attack"
		}
		deny(w, r, ip, "Nội dung yêu cầu có dấu hiệu tấn công.")
		return
	}
	if limited && active.Limits.Access.reached("access", ip) {
		over = "access"
		if active.Limits.Access.Action != "challenge" {
			action = "block"
			deny(w, r, ip, "Bạn gửi quá nhiều yêu cầu trong thời gian ngắn.")
			return
		}
	}
	if limited && holding(flood.test, ip) {
		r = withLevel(r, 2)
	}
	middleware(w, r, &action)
	if limited && action == "allow" && (status == 403 || status == 404) && active.Limits.Error.reached("error", ip) {
		over = "error"
	}
}
