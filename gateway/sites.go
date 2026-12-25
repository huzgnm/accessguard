// AccessGuard websites and custom rules, 2026-12-25. GPL-3.0.

package server

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"goProxy/core/domains"
	"goProxy/core/firewall"
	"goProxy/core/proxy"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path"
	"regexp"
	"strings"
	"sync/atomic"
	"time"
)

// nginx terminates TLS for public websites and forwards here. Loopback only.
const frontAddr = "127.0.0.1:18080"

type site struct {
	Name      string `json:"name"`
	Scheme    string `json:"scheme"`
	Backend   string `json:"backend"`
	Protect   bool   `json:"protect"`
	Challenge bool   `json:"challenge"`
	Flood     bool   `json:"flood"`
}

type condition struct {
	Field string `json:"field"`
	Op    string `json:"op"`
	Value string `json:"value"`
	expr  *regexp.Regexp
	nets  []*net.IPNet
	list  []string
}

type rule struct {
	ID     int         `json:"id"`
	Site   string      `json:"site"`
	Action string      `json:"action"`
	When   []condition `json:"when"`
}

type ruleset struct {
	Sites   []site            `json:"sites"`
	Rules   []rule            `json:"rules"`
	Ceiling int               `json:"ceiling"`
	Modules map[string]string `json:"modules"`
	Limits  struct {
		Access limit `json:"access"`
		Attack limit `json:"attack"`
		Error  limit `json:"error"`
	} `json:"limits"`
	byName map[string]site
}

type contextKey int

const (
	frontKey contextKey = iota
	levelKey
	statusKey
)

var current atomic.Pointer[ruleset]

func init() {
	current.Store(&ruleset{byName: map[string]site{}})
}

func watchSites() {
	var seen string
	for {
		raw, err := os.ReadFile("sites.json")
		if err == nil && string(raw) != seen {
			next := &ruleset{}
			if json.Unmarshal(raw, next) == nil {
				apply(next)
				seen = string(raw)
			}
		}
		time.Sleep(time.Second)
	}
}

// apply publishes a complete configuration at once. A request sees the old or the new one.
func apply(next *ruleset) {
	old := current.Load()
	next.byName = map[string]site{}
	for _, s := range next.Sites {
		next.byName[s.Name] = s
		if before, ok := old.byName[s.Name]; !ok || before != s {
			register(s)
		}
	}
	valid := next.Rules[:0]
	for _, r := range next.Rules {
		if r.compile() {
			valid = append(valid, r)
		}
	}
	next.Rules = valid
	firewall.Mutex.Lock()
	for name := range old.byName {
		if _, ok := next.byName[name]; !ok {
			// The settings stay in DomainsMap, because the monitor may still read them.
			delete(domains.DomainsData, name)
		}
	}
	firewall.Mutex.Unlock()
	current.Store(next)
}

func note(r *http.Request, code int) {
	if status, ok := r.Context().Value(statusKey).(*int); ok {
		*status = code
	}
}

func register(s site) {
	target := httputil.NewSingleHostReverseProxy(&url.URL{Scheme: s.Scheme, Host: s.Backend})
	target.Transport = &http.Transport{
		DialContext:           (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		TLSClientConfig:       &tls.Config{ServerName: s.Name, MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 60 * time.Second,
		IdleConnTimeout:       60 * time.Second,
		MaxIdleConnsPerHost:   64,
	}
	target.FlushInterval = -1
	target.ModifyResponse = func(res *http.Response) error {
		note(res.Request, res.StatusCode)
		return nil
	}
	target.ErrorHandler = func(w http.ResponseWriter, r *http.Request, err error) {
		note(r, http.StatusBadGateway)
		http.Error(w, "AccessGuard: backend unavailable", http.StatusBadGateway)
	}
	domains.DomainsMap.Store(s.Name, domains.DomainSettings{
		Name: s.Name, DomainProxy: target,
		BypassStage1: 75, BypassStage2: 250,
		DisableBypassStage3: 100, DisableRawStage3: 250,
		DisableBypassStage2: 50, DisableRawStage2: 75,
	})
	firewall.Mutex.Lock()
	if _, ok := domains.DomainsData[s.Name]; !ok {
		domains.DomainsData[s.Name] = domains.DomainData{Name: s.Name, Stage: 1, Stage2Difficulty: 5}
	}
	firewall.Mutex.Unlock()
}

func (r *rule) compile() bool {
	if len(r.When) == 0 {
		return false
	}
	for i := range r.When {
		c := &r.When[i]
		switch {
		case c.Field == "ip":
			for _, v := range strings.Split(c.Value, ",") {
				_, block, err := net.ParseCIDR(strings.TrimSpace(v))
				if err != nil {
					return false
				}
				c.nets = append(c.nets, block)
			}
		case c.Op == "regex":
			expr, err := regexp.Compile("(?i)" + c.Value)
			if err != nil {
				return false
			}
			c.expr = expr
		case c.Field == "method" || c.Field == "country":
			for _, v := range strings.Split(c.Value, ",") {
				c.list = append(c.list, strings.ToLower(strings.TrimSpace(v)))
			}
		default:
			c.list = []string{strings.ToLower(c.Value)}
		}
	}
	return true
}

type facts struct {
	ip     net.IP
	values map[string]string
}

func describe(r *http.Request, ip, country string) facts {
	place := unescape(unescape(r.URL.EscapedPath()))
	// /shop/../admin and //admin must match a rule for /admin.
	tidy := path.Clean("/" + place)
	if strings.HasSuffix(place, "/") && tidy != "/" {
		tidy += "/"
	}
	return facts{net.ParseIP(ip), map[string]string{
		"path":    tidy,
		"query":   unescape(unescape(r.URL.RawQuery)),
		"agent":   r.UserAgent(),
		"referer": r.Referer(),
		"method":  r.Method,
		"country": country,
	}}
}

func (c *condition) match(f facts) bool {
	hit := false
	value := f.values[c.Field]
	low := strings.ToLower(value)
	switch {
	case c.Field == "ip":
		for _, block := range c.nets {
			hit = hit || block.Contains(f.ip)
		}
	case c.Op == "regex":
		return c.expr.MatchString(value)
	case c.Op == "has":
		return strings.Contains(low, c.list[0])
	case c.Op == "starts":
		return strings.HasPrefix(low, c.list[0])
	default:
		for _, v := range c.list {
			hit = hit || v == low
		}
	}
	return hit != (c.Op == "not")
}

// decide returns the first matching rule in the order shown on the dashboard.
func (s *ruleset) decide(host string, f facts) *rule {
	for i := range s.Rules {
		r := &s.Rules[i]
		if r.Site != "" && r.Site != host {
			continue
		}
		matched := true
		for j := range r.When {
			if !r.When[j].match(f) {
				matched = false
				break
			}
		}
		if matched {
			return r
		}
	}
	return nil
}

func withLevel(r *http.Request, level int) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), levelKey, level))
}

// levelFor combines the site's attack level with a rule. Level 0 asks for no check.
func levelFor(r *http.Request, stage int) int {
	level, ok := r.Context().Value(levelKey).(int)
	switch {
	case !ok:
		return stage
	case level < 0: // No routine check, but keep the ones raised by an attack.
		if stage <= 1 {
			return 0
		}
		return stage
	case level == 0 || level > stage:
		return level
	}
	return stage
}

func behindFront(r *http.Request) bool {
	return r.Context().Value(frontKey) != nil
}

func ceiling() int {
	if n := current.Load().Ceiling; n > 0 {
		return n
	}
	return proxy.IPRatelimit
}

// front accepts requests from the local nginx, which overwrites X-Real-IP.
func front(w http.ResponseWriter, r *http.Request) {
	ip := net.ParseIP(r.Header.Get("X-Real-IP"))
	if ip == nil {
		http.Error(w, "Invalid address", http.StatusBadRequest)
		return
	}
	r.RemoteAddr = net.JoinHostPort(ip.String(), "0")
	observe(w, r.WithContext(context.WithValue(r.Context(), frontKey, true)))
}

func serveFront() {
	service := &http.Server{
		Addr:              frontAddr,
		Handler:           http.HandlerFunc(front),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       90 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}
	// No total time limit, so large uploads, downloads and WebSocket stay open.
	if err := service.ListenAndServe(); err != nil {
		panic(err)
	}
}
