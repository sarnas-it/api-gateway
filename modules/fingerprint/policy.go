package fingerprint

import (
	"fmt"
	"math"
	"net"
	"net/http"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

// policyConfig — правила plugins.fingerprint: что запрещать, куда не пускать
// и как часто. Решения принимаются в Wrap по отпечатку из контекста
// соединения, а не по заголовкам запроса.
type policyConfig struct {
	denyJA4   map[string]struct{}
	denyJA3   map[string]struct{}
	traps     []string
	exclude   []string
	banFor    time.Duration
	rps       float64
	burst     int
	stateFile string
}

// policyKeys — все допустимые ключи секции. Опечатка в имени должна падать
// на старте, а не молча оставлять политику выключенной.
var policyKeys = map[string]struct{}{
	"enabled":       {},
	"ja4_header":    {},
	"ja3_header":    {},
	"source_header": {},
	"deny_ja4":      {},
	"deny_ja3":      {},
	"trap_paths":    {},
	"exclude_paths": {},
	"ban_seconds":   {},
	"ja4_rps":       {},
	"ja4_burst":     {},
	"state_file":    {},
}

const defaultBanSeconds = 86400

// parsePolicyConfig разбирает и проверяет секцию политики.
func parsePolicyConfig(cfg map[string]string) (policyConfig, error) {
	p := policyConfig{
		denyJA4: map[string]struct{}{},
		denyJA3: map[string]struct{}{},
		banFor:  defaultBanSeconds * time.Second,
		burst:   1,
	}
	var unknown []string
	for k := range cfg {
		if _, ok := policyKeys[k]; !ok {
			unknown = append(unknown, k)
		}
	}
	if len(unknown) > 0 {
		sort.Strings(unknown)
		return p, fmt.Errorf("неизвестные ключи: %s", strings.Join(unknown, ", "))
	}

	for _, h := range splitList(cfg["deny_ja4"]) {
		h = strings.ToLower(h)
		if !validJA4(h) {
			return p, fmt.Errorf("deny_ja4: некорректный отпечаток %q", h)
		}
		p.denyJA4[h] = struct{}{}
	}
	for _, h := range splitList(cfg["deny_ja3"]) {
		h = strings.ToLower(h)
		if !isHexLen(h, 32) {
			return p, fmt.Errorf("deny_ja3: некорректный хеш %q", h)
		}
		p.denyJA3[h] = struct{}{}
	}
	var err error
	if p.traps, err = parsePathPrefixes(cfg["trap_paths"]); err != nil {
		return p, fmt.Errorf("trap_paths: %w", err)
	}
	if p.exclude, err = parsePathPrefixes(cfg["exclude_paths"]); err != nil {
		return p, fmt.Errorf("exclude_paths: %w", err)
	}

	if v := strings.TrimSpace(cfg["ban_seconds"]); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 0 {
			return p, fmt.Errorf("ban_seconds: нужно целое >= 0, получено %q", v)
		}
		if n > maxBanSeconds {
			return p, fmt.Errorf("ban_seconds: не больше %d, получено %q", maxBanSeconds, v)
		}
		p.banFor = time.Duration(n) * time.Second
	}
	if v := strings.TrimSpace(cfg["ja4_rps"]); v != "" {
		f, err := strconv.ParseFloat(v, 64)
		if err != nil || f < 0 || math.IsNaN(f) || math.IsInf(f, 0) {
			return p, fmt.Errorf("ja4_rps: нужно конечное число >= 0, получено %q", v)
		}
		p.rps = f
	}
	if v := strings.TrimSpace(cfg["ja4_burst"]); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			return p, fmt.Errorf("ja4_burst: нужно целое >= 1, получено %q", v)
		}
		p.burst = n
	}
	if p.rps > 0 && p.burst < 1 {
		return p, fmt.Errorf("ja4_burst: при ja4_rps > 0 нужен burst >= 1")
	}
	if v := strings.TrimSpace(cfg["state_file"]); v != "" {
		if !filepath.IsAbs(v) {
			return p, fmt.Errorf("state_file: нужен абсолютный путь, получено %q", v)
		}
		p.stateFile = v
	}
	return p, nil
}

// active — есть ли хоть одно правило, ради которого стоит считать политику.
func (p policyConfig) active() bool {
	return len(p.denyJA4) > 0 || len(p.denyJA3) > 0 || len(p.traps) > 0 || p.rps > 0
}

// excluded — путь, который политика не трогает (health, метрики).
// Путь приходит уже очищенным: //healthz и /./healthz — тот же /healthz.
func (p policyConfig) excluded(cleaned string) bool { return hasPrefix(cleaned, p.exclude) }

// trapped — путь-ловушка: его не должно быть видно роботам.
func (p policyConfig) trapped(cleaned string) bool { return hasPrefix(cleaned, p.traps) }

// cleanPath сводит //, /./ и .. к канону до префиксных проверок: иначе
// ловушку /.env обходят запросом //.env или /./.env.
func cleanPath(p string) string {
	if p == "" {
		return "/"
	}
	return path.Clean(p)
}

// denied — отпечаток в списке запрета. Проверяются оба: JA4 основной,
// JA3 остаётся для старых клиентов и фильтров.
func (p policyConfig) denied(ja4, ja3 string) bool {
	if ja4 != "" {
		if _, ok := p.denyJA4[ja4]; ok {
			return true
		}
	}
	if ja3 != "" {
		if _, ok := p.denyJA3[ja3]; ok {
			return true
		}
	}
	return false
}

// remoteIP — адрес клиента из сокета. Доверенных прокси здесь нет: шлюз сам
// стоит на границе, а X-Forwarded-For клиент подделывает.
func remoteIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func splitList(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func parsePathPrefixes(s string) ([]string, error) {
	paths := splitList(s)
	for _, p := range paths {
		if !strings.HasPrefix(p, "/") {
			return nil, fmt.Errorf("путь %q должен начинаться с /", p)
		}
	}
	return paths, nil
}

func hasPrefix(path string, prefixes []string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(path, p) {
			return true
		}
	}
	return false
}

// validJA4 — форма t13d1516h2_<12 hex>_<12 hex> (префикс q для QUIC).
// Первая часть строго 10 символов: протокол, версия, SNI, два счётчика, ALPN.
func validJA4(s string) bool {
	parts := strings.Split(s, "_")
	if len(parts) != 3 || len(parts[0]) != 10 {
		return false
	}
	a := parts[0]
	if a[0] != 't' && a[0] != 'q' {
		return false
	}
	if !knownJA4Version(a[1:3]) {
		return false
	}
	if a[3] != 'd' && a[3] != 'i' {
		return false
	}
	if !isDigits(a[4:8]) {
		return false
	}
	if !isAlnumASCII(a[8]) || !isAlnumASCII(a[9]) {
		return false
	}
	for _, p := range parts[1:] {
		if !isHexLen(p, 12) {
			return false
		}
	}
	return true
}

// knownJA4Version — двухсимвольная версия из спеки JA4.
func knownJA4Version(v string) bool {
	switch v {
	case "13", "12", "11", "10", "s3", "s2", "d1", "d2", "d3", "00":
		return true
	}
	return false
}

func isAlnumASCII(b byte) bool {
	return b >= '0' && b <= '9' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z'
}

func isDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func isHexLen(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// policyMapMax — предел карт банов и лимитеров: под потоком разных адресов и
// отпечатков память не должна расти без границы.
const policyMapMax = 10000

// maxBanSeconds — верхняя граница бана: 10 лет. Больше — опечатка, а не
// намерение; переполнение duration молча отключало бы бан.
const maxBanSeconds = int64(10 * 365 * 24 * 3600)

// banKey — ключ бана: вид (IP или JA4) и значение. Структура вместо
// конкатенации строк: на горячем пути политика не должна аллоцировать.
type banKey struct {
	kind  uint8
	value string
}

const (
	banKindIP uint8 = iota + 1
	banKindJA4
)

// banList — баны с TTL. Протухшие записи убираются при чтении и при
// переполнении карты.
type banList struct {
	mu    sync.Mutex
	until map[banKey]time.Time
	now   func() time.Time
	max   int
}

func newBanList(now func() time.Time) *banList {
	return &banList{until: map[banKey]time.Time{}, now: now, max: policyMapMax}
}

// ban ставит бан на d и сообщает, был ли ключ забанен раньше. d <= 0 — не банить.
func (b *banList) ban(key banKey, d time.Duration) bool {
	if key.value == "" || d <= 0 {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()
	until, existed := b.until[key]
	wasActive := existed && now.Before(until)
	if len(b.until) >= b.max {
		b.sweepLocked()
	}
	if len(b.until) >= b.max {
		for k := range b.until {
			delete(b.until, k)
			break
		}
	}
	b.until[key] = now.Add(d)
	return !wasActive
}

// banUntil восстанавливает бан из файла состояния.
func (b *banList) banUntil(key banKey, until time.Time) {
	if key.value == "" {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if !until.After(b.now()) {
		return
	}
	if len(b.until) >= b.max {
		b.sweepLocked()
	}
	if len(b.until) >= b.max {
		return
	}
	b.until[key] = until
}

// snapshot отдаёт активные баны и заодно убирает протухшие.
func (b *banList) snapshot(now time.Time) []banRecord {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]banRecord, 0, len(b.until))
	for k, until := range b.until {
		if !now.Before(until) {
			delete(b.until, k)
			continue
		}
		kind := "ip"
		if k.kind == banKindJA4 {
			kind = "ja4"
		}
		out = append(out, banRecord{Kind: kind, Value: k.value, Until: until.UTC()})
	}
	return out
}

// banned проверяет бан и заодно выкидывает протухшую запись.
func (b *banList) banned(key banKey) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	until, ok := b.until[key]
	if !ok {
		return false
	}
	if b.now().After(until) {
		delete(b.until, key)
		return false
	}
	return true
}

func (b *banList) sweepLocked() {
	now := b.now()
	for k, until := range b.until {
		if now.After(until) {
			delete(b.until, k)
		}
	}
}

// ja4Limiters — token bucket на каждый отпечаток: бот с ротацией IP упирается
// в лимит, разные браузеры за одним NAT — нет.
type ja4Limiters struct {
	mu    sync.Mutex
	m     map[string]*rate.Limiter
	r     rate.Limit
	burst int
	max   int
}

func newJA4Limiters(rps float64, burst int) *ja4Limiters {
	if rps <= 0 {
		return nil
	}
	return &ja4Limiters{m: map[string]*rate.Limiter{}, r: rate.Limit(rps), burst: burst, max: policyMapMax}
}

// allow: пустой ключ или выключенный лимит — пропускаем.
func (l *ja4Limiters) allow(key string) bool {
	if l == nil || key == "" {
		return true
	}
	l.mu.Lock()
	lim, ok := l.m[key]
	if !ok {
		if len(l.m) >= l.max {
			for k := range l.m {
				delete(l.m, k)
				break
			}
		}
		lim = rate.NewLimiter(l.r, l.burst)
		l.m[key] = lim
	}
	l.mu.Unlock()
	return lim.Allow()
}
