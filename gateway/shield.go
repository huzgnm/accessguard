// AccessGuard attack modules, rate limits and IP location, 2026-12-26. GPL-3.0.

package server

import (
	"bufio"
	"bytes"
	"cmp"
	_ "embed"
	"encoding/json"
	"html/template"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/netip"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

//go:embed attacks.json
var attackFile []byte

// Only the start of a request body is inspected, the rest passes through unread.
const maxBody = 32 << 10

type module struct {
	name  string
	zones map[string]*regexp.Regexp
}

// Specific modules come first, so a request is named after its most telling part.
var moduleOrder = []string{
	"deserial", "sqli", "xss", "php", "java", "asp", "include", "cmdi", "traversal",
	"ssti", "nosql", "xxe", "ssrf", "crlf", "upload", "scanner", "probe",
}
var modules []module

func loadModules(shared map[string][]string) {
	var raw map[string]map[string]json.RawMessage
	if err := json.Unmarshal(attackFile, &raw); err != nil {
		panic(err)
	}
	if len(raw) != len(moduleOrder) {
		panic("attacks.json does not match moduleOrder")
	}
	for _, name := range moduleOrder {
		m := module{name, map[string]*regexp.Regexp{}}
		for zone, value := range raw[name] {
			var list []string
			var from string
			if zone == "inherit" && json.Unmarshal(value, &from) == nil {
				// The API recognises the same patterns in nginx logs.
				zone, list = "target", shared[from]
			} else if json.Unmarshal(value, &list) != nil {
				continue // name and hint
			}
			m.zones[zone] = regexp.MustCompile("(?im)(?:" + strings.Join(list, ")|(?:") + ")")
		}
		modules = append(modules, m)
	}
}

// parts holds the decoded pieces of a request. Every parameter is on its own line as
// key=value, so a pattern cannot match across the "&" between two parameters.
type parts struct {
	target, path, query, body, raw, agent, files, content string
}

func pairs(raw string) string {
	var b strings.Builder
	for _, item := range strings.Split(raw, "&") {
		k, v, _ := strings.Cut(item, "=")
		b.WriteString(unescape(unescape(k)) + "=" + unescape(unescape(v)) + "\n")
	}
	return b.String()
}

func flatten(v any, key string, b *strings.Builder) {
	switch v := v.(type) {
	case map[string]any:
		for k, x := range v {
			flatten(x, k, b)
		}
	case []any:
		for _, x := range v {
			flatten(x, key, b)
		}
	case string:
		b.WriteString(key + "=" + v + "\n")
	}
}

func dissect(r *http.Request) parts {
	target := r.URL.RequestURI()
	if len(target) > 8192 {
		target = target[:8192]
	}
	p := parts{target: unescape(unescape(target)), agent: r.UserAgent()}
	p.path = unescape(unescape(r.URL.EscapedPath()))
	p.query = p.path + "\n" + pairs(r.URL.RawQuery)
	if (r.Method == http.MethodPut || r.Method == "MOVE") && path.Ext(p.path) != "" {
		p.files = path.Base(p.path) + "\n"
	}
	if r.Body == nil || r.Body == http.NoBody || r.Header.Get("Content-Encoding") != "" {
		return p
	}
	kind, options, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	form := kind == "multipart/form-data"
	text := kind == "" || strings.HasPrefix(kind, "text/") || strings.Contains(kind, "json") ||
		strings.Contains(kind, "xml") || kind == "application/x-www-form-urlencoded"
	if !form && !text {
		return p
	}
	head, _ := io.ReadAll(io.LimitReader(r.Body, maxBody))
	r.Body = struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(head), r.Body), r.Body}
	switch {
	case form:
		reader := multipart.NewReader(bytes.NewReader(head), options["boundary"])
		var fields strings.Builder
		for i := 0; i < 100; i++ {
			part, err := reader.NextRawPart()
			if err != nil {
				break
			}
			data, _ := io.ReadAll(part) // a part cut off at the limit still counts
			_, names, _ := mime.ParseMediaType(part.Header.Get("Content-Disposition"))
			if name, ok := names["filename"]; ok {
				p.files += unescape(name) + "\n"
				p.content += string(data) + "\n"
			} else {
				fields.WriteString(part.FormName() + "=" + string(data) + "\n")
			}
		}
		p.body = fields.String()
	case kind == "application/x-www-form-urlencoded":
		p.body = pairs(string(head))
	default:
		p.raw = string(head)
		var value any
		if strings.Contains(kind, "json") && json.Unmarshal(head, &value) == nil {
			var b strings.Builder
			flatten(value, "", &b)
			p.body = b.String()
		} else {
			p.body = p.raw
		}
	}
	return p
}

func (m *module) hit(p *parts, strict bool) bool {
	in := func(zone string, texts ...string) bool {
		expr := m.zones[zone]
		if expr == nil {
			return false
		}
		for _, t := range texts {
			if t != "" && expr.MatchString(t) {
				return true
			}
		}
		return false
	}
	agent := m.zones["agent"] != nil && m.zones["agent"].MatchString(p.agent)
	if agent || in("target", p.target) || in("path", p.path) || in("any", p.query, p.body) ||
		in("body", p.body) || in("raw", p.raw) || in("file", p.files) || in("upload", p.content) {
		return true
	}
	if !strict {
		return false
	}
	odd := m.zones["agentstrict"]
	return in("strict", p.query, p.body, p.raw) || in("targetstrict", p.target) ||
		in("pathstrict", p.path) || in("filestrict", p.files) || (odd != nil && odd.MatchString(p.agent))
}

// examine returns the module that recognised the request and whether to stop it.
func (s *ruleset) examine(p *parts) (string, bool) {
	noted := ""
	for i := range modules {
		m := &modules[i]
		mode := s.Modules[m.name]
		if mode == "off" || !m.hit(p, mode == "strict") {
			continue
		}
		if mode != "audit" {
			return m.name, true
		}
		if noted == "" {
			noted = m.name
		}
	}
	return noted, false
}

type limit struct {
	On      bool   `json:"on"`
	Count   int    `json:"count"`
	Seconds int    `json:"seconds"`
	Minutes int    `json:"minutes"`
	Action  string `json:"action"`
}

type counter struct {
	start     int64
	now, last int
}

// flood counts per address in memory. A new block is held here for a few seconds until
// the API has stored it as a policy, so an operator can see and lift it.
var flood = struct {
	sync.Mutex
	seen map[string]*counter
	held map[string]int64
	test map[string]int64
}{seen: map[string]*counter{}, held: map[string]int64{}, test: map[string]int64{}}

const handover = 5

func (l limit) reached(kind, ip string) bool {
	if !l.On || l.Count < 1 || l.Seconds < 1 {
		return false
	}
	now, span := time.Now().Unix(), int64(l.Seconds)
	flood.Lock()
	defer flood.Unlock()
	key := kind + " " + ip
	c := flood.seen[key]
	if c == nil {
		c = &counter{start: now}
		flood.seen[key] = c
	}
	if passed := now - c.start; passed >= 2*span {
		*c = counter{start: now}
	} else if passed >= span {
		*c = counter{start: c.start + span, last: c.now}
	}
	c.now++
	// The previous span counts in proportion to how much of it is still in the window.
	past := int64(c.last) * (span - (now - c.start)) / span
	if int64(c.now)+past < int64(l.Count) {
		return false
	}
	delete(flood.seen, key)
	if l.Action == "challenge" {
		flood.test[ip] = now + int64(l.Minutes)*60
	} else {
		flood.held[ip] = now + handover
	}
	return true
}

func holding(list map[string]int64, ip string) bool {
	flood.Lock()
	defer flood.Unlock()
	return list[ip] > time.Now().Unix()
}

func sweepFlood() {
	for range time.Tick(time.Minute) {
		now := time.Now().Unix()
		flood.Lock()
		for k, c := range flood.seen {
			if now-c.start > 7200 {
				delete(flood.seen, k)
			}
		}
		if len(flood.seen) > 200000 {
			flood.seen = map[string]*counter{}
		}
		for _, list := range []map[string]int64{flood.held, flood.test} {
			for ip, until := range list {
				if until <= now {
					delete(list, ip)
				}
			}
		}
		flood.Unlock()
	}
}

// IP location comes from geo.tsv, written by deploy/geo.py. Without it the country of a
// visitor is unknown and a country condition never matches.
type span struct {
	from, to netip.Addr
	country  string
}

var places []span

func loadPlaces() {
	file, err := os.Open("geo.tsv")
	if err != nil {
		return
	}
	defer file.Close()
	codes := map[string]string{}
	for lines := bufio.NewScanner(file); lines.Scan(); {
		f := strings.Split(lines.Text(), "\t")
		if len(f) != 3 || len(f[2]) != 2 {
			continue
		}
		from, err1 := netip.ParseAddr(f[0])
		to, err2 := netip.ParseAddr(f[1])
		if err1 != nil || err2 != nil {
			continue
		}
		if codes[f[2]] == "" {
			codes[f[2]] = strings.Clone(f[2])
		}
		places = append(places, span{from, to, codes[f[2]]})
	}
	slices.SortFunc(places, func(a, b span) int { return a.from.Compare(b.from) })
}

func locate(ip string) string {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return ""
	}
	i, found := slices.BinarySearchFunc(places, addr, func(s span, a netip.Addr) int {
		return cmp.Compare(s.from.Compare(a), 0)
	})
	if !found {
		i--
	}
	if i < 0 || places[i].to.Less(addr) || places[i].from.Is4() != addr.Is4() {
		return ""
	}
	return places[i].country
}

var page = template.Must(template.New("").Parse(`<!doctype html><html lang="vi"><meta charset="utf-8">
<meta name="viewport" content="width=device-width"><meta name="robots" content="noindex"><title>Yêu cầu đã bị chặn</title>
<style>body{margin:0;min-height:100vh;display:grid;place-items:center;background:#f4f7f8;color:#17313a;font:16px/1.6 system-ui,sans-serif}
main{background:#fff;max-width:460px;margin:20px;padding:44px 40px;border-radius:10px;box-shadow:0 10px 40px #17313a14;text-align:center}
svg{width:64px}h1{font-size:24px;margin:18px 0 8px}p{color:#546c75;margin:0 0 26px}
dl{display:grid;grid-template-columns:auto 1fr;gap:8px 18px;margin:0;padding-top:20px;border-top:1px solid #e3eaec;text-align:left;font-size:14px}
dt{color:#6b8089}dd{margin:0;text-align:right;overflow-wrap:anywhere}</style>
<main><svg viewBox="0 0 24 24" fill="none" stroke="#d9485f" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10Z"/><path d="m9.5 9.5 5 5m0-5-5 5"/></svg>
<h1>Yêu cầu đã bị chặn</h1><p>{{.Text}}</p>
<dl><dt>Địa chỉ của bạn</dt><dd>{{.IP}}</dd><dt>Thời gian</dt><dd>{{.Time}}</dd><dt>Bảo vệ bởi</dt><dd>AccessGuard</dd></dl></main></html>`))

func deny(w http.ResponseWriter, r *http.Request, ip, text string) {
	if !strings.Contains(r.Header.Get("Accept"), "text/html") {
		http.Error(w, "AccessGuard: request blocked", http.StatusForbidden)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusForbidden)
	stamp := time.Now().UTC().Add(7 * time.Hour).Format("15:04:05 02/01/2006")
	page.Execute(w, map[string]string{"Text": text, "IP": ip, "Time": stamp})
}
