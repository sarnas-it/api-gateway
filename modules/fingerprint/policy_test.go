package fingerprint

import (
	"context"
	"expvar"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"code.sarnas.ru/api-gateway/pkg/plugin"
)

// newTestModule собирает модуль с конфигом и падает на ошибке конфигурации.
func newTestModule(t *testing.T, cfg map[string]string) *module {
	t.Helper()
	m := newModule()
	if err := m.Configure(cfg); err != nil {
		t.Fatalf("конфиг: %v", err)
	}
	return m
}

// withFP кладёт отпечаток в контекст так, как это делает ConnContext.
func withFP(r *http.Request, ja4, ja3 string) *http.Request {
	v := fpValues{srcv: []string{sourceGateway}}
	if ja4 != "" {
		v.ja4v = []string{ja4}
	}
	if ja3 != "" {
		v.ja3v = []string{ja3}
	}
	return r.WithContext(context.WithValue(r.Context(), ctxKey{}, &holder{v: v}))
}

// servePolicy прогоняет запрос через Wrap и возвращает код, Retry-After и
// признак того, что запрос дошёл до следующего обработчика.
func servePolicy(t *testing.T, m *module, method, path, remote, ja4, ja3 string) (code int, retryAfter string, reached bool) {
	t.Helper()
	h := m.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached = true
		w.WriteHeader(http.StatusOK)
	}))
	r := httptest.NewRequest(method, path, nil)
	if remote != "" {
		r.RemoteAddr = remote
	}
	if ja4 != "" || ja3 != "" {
		r = withFP(r, ja4, ja3)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w.Code, w.Header().Get("Retry-After"), reached
}

func TestConfigureRejectsUnknownPolicyKey(t *testing.T) {
	m := newModule()
	if err := m.Configure(map[string]string{"deny_ja": "x"}); err == nil {
		t.Fatal("опечатка в ключе должна быть ошибкой")
	}
}

func TestConfigurePolicyDefaults(t *testing.T) {
	m := newTestModule(t, nil)
	if m.policy.banFor != 24*time.Hour {
		t.Fatalf("banFor = %v", m.policy.banFor)
	}
	if m.policy.burst < 1 {
		t.Fatalf("burst = %d", m.policy.burst)
	}
}

func TestConfigureParsesDenyLists(t *testing.T) {
	m := newTestModule(t, map[string]string{
		"deny_ja4": "T13D1516H2_8DAAF6152771_E5627EFA2AB1, q13d0313h3_55b375c5d22e_f902b76752af",
		"deny_ja3": "4EA056E63B7910CBF543F0C095064DFE",
	})
	if !m.policy.denied("t13d1516h2_8daaf6152771_e5627efa2ab1", "") {
		t.Fatal("JA4 в верхнем регистре не нормализован")
	}
	if !m.policy.denied("", "4ea056e63b7910cbf543f0c095064dfe") {
		t.Fatal("JA3 не принят")
	}
}

func TestConfigureRejectsBadHashesAndPaths(t *testing.T) {
	for _, cfg := range []map[string]string{
		{"deny_ja4": "не-хеш"},
		{"deny_ja3": "1234"},
		{"trap_paths": "wp-login.php"},
		{"exclude_paths": "healthz"},
		{"ban_seconds": "-1"},
		{"ja4_rps": "-1"},
		{"ja4_rps": "5", "ja4_burst": "0"},
		{"deny_ja4": "t13d1516h_8daaf6152771_e5627efa2ab1"},
		{"deny_ja4": "txxxxxxxxx_8daaf6152771_e5627efa2ab1"},
		{"ban_seconds": "99999999999"},
		{"ja4_rps": "NaN"},
		{"ja4_rps": "Inf"},
	} {
		if err := newModule().Configure(cfg); err == nil {
			t.Fatalf("конфиг %v должен отвергаться", cfg)
		}
	}
}

func TestPolicyDeniesJA4(t *testing.T) {
	m := newTestModule(t, map[string]string{
		"deny_ja4": "t13d1516h2_8daaf6152771_e5627efa2ab1",
	})
	code, _, reached := servePolicy(t, m, "GET", "/", "192.0.2.1:1000",
		"t13d1516h2_8daaf6152771_e5627efa2ab1", "")
	if code != http.StatusForbidden || reached {
		t.Fatalf("код = %d, дошло = %v", code, reached)
	}
}

func TestPolicyDeniesJA3WhenNoJA4(t *testing.T) {
	m := newTestModule(t, map[string]string{
		"deny_ja3": "4ea056e63b7910cbf543f0c095064dfe",
	})
	code, _, reached := servePolicy(t, m, "GET", "/", "192.0.2.1:1000", "", "4ea056e63b7910cbf543f0c095064dfe")
	if code != http.StatusForbidden || reached {
		t.Fatalf("код = %d, дошло = %v", code, reached)
	}
}

func TestPolicyNoFingerprintNotDenied(t *testing.T) {
	m := newTestModule(t, map[string]string{
		"deny_ja4": "t13d1516h2_8daaf6152771_e5627efa2ab1",
	})
	code, _, reached := servePolicy(t, m, "GET", "/", "192.0.2.1:1000", "", "")
	if code != http.StatusOK || !reached {
		t.Fatalf("код = %d, дошло = %v", code, reached)
	}
}

func TestPolicyExcludePathBypasses(t *testing.T) {
	m := newTestModule(t, map[string]string{
		"deny_ja4":      "t13d1516h2_8daaf6152771_e5627efa2ab1",
		"exclude_paths": "/healthz",
	})
	code, _, reached := servePolicy(t, m, "GET", "/healthz", "192.0.2.1:1000",
		"t13d1516h2_8daaf6152771_e5627efa2ab1", "")
	if code != http.StatusOK || !reached {
		t.Fatalf("код = %d, дошло = %v", code, reached)
	}
}

func TestPolicyTrapReturns404AndBansIP(t *testing.T) {
	m := newTestModule(t, map[string]string{"trap_paths": "/.env", "ban_seconds": "60"})
	code, _, reached := servePolicy(t, m, "GET", "/.env", "192.0.2.9:1111", "t13d1516h2_8daaf6152771_e5627efa2ab1", "")
	if code != http.StatusNotFound || reached {
		t.Fatalf("ловушка: код = %d, дошло = %v", code, reached)
	}
	code, _, reached = servePolicy(t, m, "GET", "/", "192.0.2.9:1111", "t13d1516h2_8daaf6152771_e5627efa2ab1", "")
	if code != http.StatusForbidden || reached {
		t.Fatalf("после ловушки: код = %d, дошло = %v", code, reached)
	}
}

func TestPolicyTrapBansJA4AcrossIPs(t *testing.T) {
	m := newTestModule(t, map[string]string{"trap_paths": "/.git", "ban_seconds": "60"})
	const ja4 = "t13d1516h2_8daaf6152771_e5627efa2ab1"
	if code, _, _ := servePolicy(t, m, "GET", "/.git/config", "192.0.2.9:1111", ja4, ""); code != http.StatusNotFound {
		t.Fatalf("ловушка: код = %d", code)
	}
	code, _, reached := servePolicy(t, m, "GET", "/", "198.51.100.7:2222", ja4, "")
	if code != http.StatusForbidden || reached {
		t.Fatalf("другой IP с тем же JA4: код = %d, дошло = %v", code, reached)
	}
}

func TestPolicyBanExpires(t *testing.T) {
	m := newTestModule(t, map[string]string{"trap_paths": "/.env", "ban_seconds": "60"})
	servePolicy(t, m, "GET", "/.env", "192.0.2.9:1111", "", "")
	m.bans.now = func() time.Time { return time.Now().Add(2 * time.Minute) }
	code, _, reached := servePolicy(t, m, "GET", "/", "192.0.2.9:1111", "", "")
	if code != http.StatusOK || !reached {
		t.Fatalf("после истечения бана: код = %d, дошло = %v", code, reached)
	}
}

func TestPolicyBanZeroDoesNotBan(t *testing.T) {
	m := newTestModule(t, map[string]string{"trap_paths": "/.env", "ban_seconds": "0"})
	if code, _, _ := servePolicy(t, m, "GET", "/.env", "192.0.2.9:1111", "", ""); code != http.StatusNotFound {
		t.Fatalf("ловушка: код = %d", code)
	}
	code, _, reached := servePolicy(t, m, "GET", "/", "192.0.2.9:1111", "", "")
	if code != http.StatusOK || !reached {
		t.Fatalf("ban_seconds=0 не должен банить: код = %d", code)
	}
}

func TestPolicyBannedClientStillGetsHealth(t *testing.T) {
	m := newTestModule(t, map[string]string{
		"trap_paths":    "/.env",
		"exclude_paths": "/healthz",
		"ban_seconds":   "60",
	})
	servePolicy(t, m, "GET", "/.env", "192.0.2.9:1111", "", "")
	code, _, reached := servePolicy(t, m, "GET", "/healthz", "192.0.2.9:1111", "", "")
	if code != http.StatusOK || !reached {
		t.Fatalf("health при бане: код = %d, дошло = %v", code, reached)
	}
}

func TestPolicyRateLimitPerJA4(t *testing.T) {
	m := newTestModule(t, map[string]string{"ja4_rps": "1", "ja4_burst": "2"})
	const ja4 = "t13d1516h2_8daaf6152771_e5627efa2ab1"
	for i := 0; i < 2; i++ {
		if code, _, _ := servePolicy(t, m, "GET", "/", "192.0.2.9:1111", ja4, ""); code != http.StatusOK {
			t.Fatalf("запрос %d: код = %d", i, code)
		}
	}
	code, retryAfter, reached := servePolicy(t, m, "GET", "/", "192.0.2.9:1111", ja4, "")
	if code != http.StatusTooManyRequests || reached {
		t.Fatalf("третий запрос: код = %d, дошло = %v", code, reached)
	}
	if retryAfter != "1" {
		t.Fatalf("Retry-After = %q", retryAfter)
	}
}

func TestPolicyRateLimitIgnoresOtherJA4(t *testing.T) {
	m := newTestModule(t, map[string]string{"ja4_rps": "1", "ja4_burst": "1"})
	servePolicy(t, m, "GET", "/", "192.0.2.9:1111", "t13d1516h2_8daaf6152771_e5627efa2ab1", "")
	code, _, reached := servePolicy(t, m, "GET", "/", "192.0.2.9:1111", "q13d0313h3_55b375c5d22e_f902b76752af", "")
	if code != http.StatusOK || !reached {
		t.Fatalf("другой JA4 не должен упираться в чужой лимит: код = %d", code)
	}
}

func TestPolicyRateLimitSkippedWithoutFingerprint(t *testing.T) {
	m := newTestModule(t, map[string]string{"ja4_rps": "1", "ja4_burst": "1"})
	for i := 0; i < 3; i++ {
		code, _, reached := servePolicy(t, m, "GET", "/", "192.0.2.9:1111", "", "")
		if code != http.StatusOK || !reached {
			t.Fatalf("без отпечатка запрос %d: код = %d", i, code)
		}
	}
}

func metricValue(t *testing.T, name string) int64 {
	t.Helper()
	v, ok := expvar.Get(name).(*expvar.Int)
	if !ok {
		t.Fatalf("метрика %s не зарегистрирована", name)
	}
	return v.Value()
}

func TestPolicyMetricsIncrement(t *testing.T) {
	m := newTestModule(t, map[string]string{
		"deny_ja4":    "t13d1516h2_8daaf6152771_e5627efa2ab1",
		"trap_paths":  "/.env",
		"ban_seconds": "60",
		"ja4_rps":     "1",
		"ja4_burst":   "1",
	})
	denied, limited := metricValue(t, "fingerprint_denied_total"),
		metricValue(t, "fingerprint_limited_total")
	trap, banned := metricValue(t, "fingerprint_trap_total"),
		metricValue(t, "fingerprint_banned_total")

	servePolicy(t, m, "GET", "/", "192.0.2.9:1111", "t13d1516h2_8daaf6152771_e5627efa2ab1", "")
	servePolicy(t, m, "GET", "/.env", "192.0.2.10:1111", "", "")
	servePolicy(t, m, "GET", "/", "192.0.2.10:1111", "", "")
	const limitedJA4 = "q13d0313h3_55b375c5d22e_f902b76752af"
	servePolicy(t, m, "GET", "/", "192.0.2.11:1111", limitedJA4, "")
	servePolicy(t, m, "GET", "/", "192.0.2.11:1111", limitedJA4, "")

	if got := metricValue(t, "fingerprint_denied_total"); got != denied+1 {
		t.Fatalf("denied = %d, ожидалось %d", got, denied+1)
	}
	if got := metricValue(t, "fingerprint_trap_total"); got != trap+1 {
		t.Fatalf("trap = %d, ожидалось %d", got, trap+1)
	}
	if got := metricValue(t, "fingerprint_banned_total"); got != banned+1 {
		t.Fatalf("banned = %d, ожидалось %d", got, banned+1)
	}
	if got := metricValue(t, "fingerprint_limited_total"); got != limited+1 {
		t.Fatalf("limited = %d, ожидалось %d", got, limited+1)
	}
}

// Ловушку нельзя обойти «неканоничным» путём: ядро нормализует его позже,
// политика должна видеть тот же путь.
func TestPolicyTrapCleansPath(t *testing.T) {
	m := newTestModule(t, map[string]string{"trap_paths": "/.env", "ban_seconds": "0"})
	for _, p := range []string{"/.env", "//.env", "/./.env"} {
		if code, _, reached := servePolicy(t, m, "GET", p, "192.0.2.9:1111", "", ""); code != http.StatusNotFound || reached {
			t.Fatalf("путь %q: код = %d, дошло = %v", p, code, reached)
		}
	}
}

func TestPolicyExcludeCleansPath(t *testing.T) {
	m := newTestModule(t, map[string]string{
		"deny_ja4":      "t13d1516h2_8daaf6152771_e5627efa2ab1",
		"exclude_paths": "/healthz",
	})
	code, _, reached := servePolicy(t, m, "GET", "//healthz", "192.0.2.9:1111",
		"t13d1516h2_8daaf6152771_e5627efa2ab1", "")
	if code != http.StatusOK || !reached {
		t.Fatalf("//healthz: код = %d, дошло = %v", code, reached)
	}
}

func TestPolicyTrapBodyEmpty(t *testing.T) {
	m := newTestModule(t, map[string]string{"trap_paths": "/.env", "ban_seconds": "0"})
	h := m.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	r := httptest.NewRequest("GET", "/.env", nil)
	r.RemoteAddr = "192.0.2.9:1111"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusNotFound {
		t.Fatalf("код = %d", w.Code)
	}
	if w.Body.Len() != 0 {
		t.Fatalf("тело ловушки = %q, ожидалось пустое", w.Body.String())
	}
}

// Исключённые пути (health/metrics) проходят без проверок, но заголовки
// отпечатка обязаны уходить апстриму: иначе счётчик на health замолкает.
func TestPolicyExcludedPathKeepsHeaders(t *testing.T) {
	const ja4 = "t13d1516h2_8daaf6152771_e5627efa2ab1"
	m := newTestModule(t, map[string]string{
		"deny_ja4":      ja4,
		"exclude_paths": "/healthz",
	})
	var got4, gotSrc string
	h := m.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got4, gotSrc = r.Header.Get("X-JA4"), r.Header.Get("X-FP-Source")
	}))
	r := httptest.NewRequest("GET", "/healthz", nil)
	r.RemoteAddr = "192.0.2.9:1111"
	r = withFP(r, ja4, "")
	h.ServeHTTP(httptest.NewRecorder(), r)
	if got4 != ja4 || gotSrc != sourceGateway {
		t.Fatalf("X-JA4 = %q, X-FP-Source = %q", got4, gotSrc)
	}
}

// Активная политика не должна аллоцировать на горячем пути: ключи бана —
// структуры, путь чистится без копии.
func TestPolicyActiveNoAllocs(t *testing.T) {
	const ja4 = "t13d1516h2_8daaf6152771_e5627efa2ab1"
	m := newTestModule(t, map[string]string{"deny_ja4": "q13d0313h3_55b375c5d22e_f902b76752af"})
	h := m.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	r := httptest.NewRequest("GET", "/api/x", nil)
	r.RemoteAddr = "192.0.2.9:1111"
	r = withFP(r, ja4, "")
	w := httptest.NewRecorder()

	if allocs := testing.AllocsPerRun(100, func() { h.ServeHTTP(w, r) }); allocs != 0 {
		t.Fatalf("активная политика аллоцирует: %v allocs/op", allocs)
	}
}

func TestStateFileRequiresAbsolutePath(t *testing.T) {
	if err := newModule().Configure(map[string]string{"state_file": "bans.json"}); err == nil {
		t.Fatal("относительный state_file должен отвергаться")
	}
}

func TestStateFilePersistsAndLoadsBans(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bans.json")
	m := newTestModule(t, map[string]string{
		"trap_paths":  "/.env",
		"ban_seconds": "60",
		"state_file":  path,
	})
	defer m.state.close()

	const ja4 = "t13d1516h2_8daaf6152771_e5627efa2ab1"
	servePolicy(t, m, "GET", "/.env", "192.0.2.9:1111", ja4, "")
	m.state.flush(true)

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("файл не записан: %v", err)
	}
	if !strings.Contains(string(data), "192.0.2.9") || !strings.Contains(string(data), ja4) {
		t.Fatalf("в файле нет банов: %s", data)
	}

	restored := newTestModule(t, map[string]string{"state_file": path})
	defer restored.state.close()
	if !restored.bans.banned(banKey{banKindIP, "192.0.2.9"}) {
		t.Fatal("бан IP не восстановлен")
	}
	if !restored.bans.banned(banKey{banKindJA4, ja4}) {
		t.Fatal("бан JA4 не восстановлен")
	}
}

func TestStateFileDropsExpiredAndIgnoresCorrupt(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "bans.json")
	now := time.Now().UTC()
	body := `{"bans":[` +
		`{"kind":"ip","value":"192.0.2.1","until":"` + now.Add(time.Hour).Format(time.RFC3339) + `"},` +
		`{"kind":"ip","value":"192.0.2.2","until":"` + now.Add(-time.Hour).Format(time.RFC3339) + `"}]}`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	m := newTestModule(t, map[string]string{"state_file": path})
	defer m.state.close()
	if !m.bans.banned(banKey{banKindIP, "192.0.2.1"}) {
		t.Fatal("активный бан не загружен")
	}
	if m.bans.banned(banKey{banKindIP, "192.0.2.2"}) {
		t.Fatal("протухший бан не выкинут")
	}

	corrupt := filepath.Join(dir, "corrupt.json")
	if err := os.WriteFile(corrupt, []byte("not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	bad := newTestModule(t, map[string]string{"state_file": corrupt})
	defer bad.state.close()
	if bad.bans.banned(banKey{banKindIP, "192.0.2.1"}) {
		t.Fatal("битый файл не должен давать банов")
	}
}

// Запись идёт в фоне: обработчик бана не ждёт диск.
func TestStateWriteDoesNotBlockRequest(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bans.json")
	m := newTestModule(t, map[string]string{"trap_paths": "/.env", "ban_seconds": "60", "state_file": path})
	defer m.state.close()
	m.state.debounce = time.Hour // писатель не должен сработать сам

	servePolicy(t, m, "GET", "/.env", "192.0.2.9:1111", "", "")
	if _, err := os.Stat(path); err == nil {
		t.Fatal("файл записан синхронно в обработчике")
	}
	m.state.flush(true)
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("flush не записал файл: %v", err)
	}
}

type fakeSink struct {
	mu     sync.Mutex
	events []fakeEvent
}

type fakeEvent struct {
	name   string
	fields map[string]any
}

func (f *fakeSink) PublishEvent(name string, fields map[string]any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.events = append(f.events, fakeEvent{name: name, fields: fields})
}

func (f *fakeSink) snapshot() []fakeEvent {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]fakeEvent(nil), f.events...)
}

func TestBanEventOncePerNewBan(t *testing.T) {
	sink := &fakeSink{}
	plugin.SetEventSink(sink)
	defer plugin.SetEventSink(nil)

	m := newTestModule(t, map[string]string{"trap_paths": "/.env", "ban_seconds": "60"})
	servePolicy(t, m, "GET", "/.env", "192.0.2.9:1111", "", "")
	servePolicy(t, m, "GET", "/", "192.0.2.9:1111", "", "") // уже забанен

	events := sink.snapshot()
	if len(events) != 1 {
		t.Fatalf("событий = %d, ожидалось одно на новый бан", len(events))
	}
	if events[0].name != "fingerprint.ban" {
		t.Fatalf("событие = %q", events[0].name)
	}
	if events[0].fields["kind"] != "ip" || events[0].fields["reason"] != "trap" ||
		events[0].fields["value"] != "192.0.2.9" || events[0].fields["path"] != "/.env" {
		t.Fatalf("поля события: %+v", events[0].fields)
	}
}

func TestBanZeroDoesNotEmitEvent(t *testing.T) {
	sink := &fakeSink{}
	plugin.SetEventSink(sink)
	defer plugin.SetEventSink(nil)

	m := newTestModule(t, map[string]string{"trap_paths": "/.env", "ban_seconds": "0"})
	servePolicy(t, m, "GET", "/.env", "192.0.2.9:1111", "", "")
	if got := len(sink.snapshot()); got != 0 {
		t.Fatalf("событий = %d при ban_seconds=0", got)
	}
}

// Пачка банов схлопывается в одну запись: файл не переписывается на каждый бан.
func TestStateWritesCoalesce(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bans.json")
	m := newTestModule(t, map[string]string{"state_file": path, "ban_seconds": "60"})
	defer m.state.close()
	m.state.debounce = time.Hour

	before := stateWrites.Value()
	for i := 0; i < 50; i++ {
		m.ban(banKey{banKindIP, "192.0.2." + strconv.Itoa(i)}, "ip", "192.0.2."+strconv.Itoa(i), "trap", "", "/")
	}
	m.state.flush(false)
	if got := stateWrites.Value() - before; got != 1 {
		t.Fatalf("записей = %d на 50 банов, ожидалась одна", got)
	}
}

// Остановка шлюза сбрасывает баны на диск: иначе последние 300 мс банов
// терялись бы при каждом штатном рестарте.
func TestStopFlushesPendingBans(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bans.json")
	m := newTestModule(t, map[string]string{"trap_paths": "/.env", "ban_seconds": "60", "state_file": path})
	m.state.debounce = time.Hour // сам писатель не сработает

	servePolicy(t, m, "GET", "/.env", "192.0.2.9:1111", "", "")
	m.Stop()
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("Stop не сбросил баны: %v", err)
	}
}

// Ловушка с TLS-клиентом ставит два бана — IP и JA4, значит и два события.
func TestTrapWithJA4EmitsTwoBans(t *testing.T) {
	sink := &fakeSink{}
	plugin.SetEventSink(sink)
	defer plugin.SetEventSink(nil)

	m := newTestModule(t, map[string]string{"trap_paths": "/.env", "ban_seconds": "60"})
	const ja4 = "t13d1516h2_8daaf6152771_e5627efa2ab1"
	servePolicy(t, m, "GET", "/.env", "192.0.2.9:1111", ja4, "")

	events := sink.snapshot()
	if len(events) != 2 {
		t.Fatalf("событий = %d, ожидалось два (ip и ja4)", len(events))
	}
	kinds := map[any]bool{}
	for _, e := range events {
		kinds[e.fields["kind"]] = true
	}
	if !kinds["ip"] || !kinds["ja4"] {
		t.Fatalf("виды событий: %+v", kinds)
	}
}
