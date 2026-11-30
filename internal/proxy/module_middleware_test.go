package proxy

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"

	"go.uber.org/zap"

	"code.sarnas.ru/api-gateway/internal/config"
	"code.sarnas.ru/api-gateway/pkg/plugin"
)

// countingModule считает применения middleware и вызовы Stop.
type countingModule struct {
	hits    atomic.Int64
	stopped atomic.Int64
}

func (*countingModule) Name() string { return "test-counting-module" }

func (c *countingModule) Stop() { c.stopped.Add(1) }

func (c *countingModule) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c.hits.Add(1)
		next.ServeHTTP(w, r)
	})
}

var (
	countingOnce sync.Once
	countingMod  = &countingModule{}
)

// Модули применяются ровно один раз — на уровне серверного обработчика
// (SetMiddleware), а не ещё и внутри mp.handler. Двойная обёртка ломала
// stateful-модули: лимитер съедал два токена на запрос.
func TestModulesAppliedOnceByAppMiddleware(t *testing.T) {
	countingOnce.Do(func() { plugin.Register(countingMod) })

	cfg := &config.Config{}
	cfg.Server.Port = 8080
	cfg.JWT.SecretKey = "test-secret"
	cfg.JWT.Algorithm = "HS256"
	cfg.Targets = []config.TargetConfig{{Name: "api", URL: "http://127.0.0.1:1"}}
	mp, err := NewMultiProxy(cfg, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}

	do := func(h http.Handler) {
		req := httptest.NewRequest(http.MethodGet, "/api/x", nil)
		h.ServeHTTP(httptest.NewRecorder(), req)
	}

	// Без SetMiddleware модуль не должен применяться внутри прокси.
	countingMod.hits.Store(0)
	do(mp)
	if got := countingMod.hits.Load(); got != 0 {
		t.Fatalf("модуль применён внутри mp.handler: %d раз на запрос", got)
	}

	mp.SetMiddleware(func(next http.Handler) http.Handler {
		return plugin.ChainHTTP(next, plugin.HTTPMiddlewares())
	})
	countingMod.hits.Store(0)
	do(mp.wrapMiddleware(http.Handler(mp)))
	if got := countingMod.hits.Load(); got != 1 {
		t.Fatalf("модуль применён %d раз на запрос, ожидался один", got)
	}
}

// Plaintext-порт при redirect_http: false проксирует запросы сам; они должны
// идти через ту же цепочку модулей, иначе политики отпечатка обходятся с :80.
func TestPlainHTTPRedirectHandlerUsesWrappedProxy(t *testing.T) {
	countingOnce.Do(func() { plugin.Register(countingMod) })

	cfg := &config.Config{}
	cfg.Server.Port = 8080
	cfg.JWT.SecretKey = "test-secret"
	cfg.JWT.Algorithm = "HS256"
	cfg.TLS = &config.TLSConfig{RedirectHTTP: false}
	cfg.Targets = []config.TargetConfig{{Name: "api", URL: "http://127.0.0.1:1"}}
	mp, err := NewMultiProxy(cfg, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	mp.SetMiddleware(func(next http.Handler) http.Handler {
		return plugin.ChainHTTP(next, plugin.HTTPMiddlewares())
	})

	public := mp.wrapMiddleware(http.Handler(mp))
	h := mp.httpRedirectHandler(public)

	countingMod.hits.Store(0)
	req := httptest.NewRequest(http.MethodGet, "/api/x", nil)
	h.ServeHTTP(httptest.NewRecorder(), req)
	if got := countingMod.hits.Load(); got != 1 {
		t.Fatalf("plaintext-путь: модуль применён %d раз, ожидался один", got)
	}
}

// MultiProxy.Stop обязан останавливать модули: иначе модуль с фоновым
// состоянием (файл банов) теряет незаписанные данные при рестарте.
func TestStopModulesOnProxyStop(t *testing.T) {
	countingOnce.Do(func() { plugin.Register(countingMod) })

	cfg := &config.Config{}
	cfg.Server.Port = 8080
	cfg.JWT.SecretKey = "test-secret"
	cfg.JWT.Algorithm = "HS256"
	cfg.Targets = []config.TargetConfig{{Name: "api", URL: "http://127.0.0.1:1"}}
	mp, err := NewMultiProxy(cfg, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	countingMod.stopped.Store(0)
	if err := mp.Stop(context.Background()); err != nil {
		t.Fatalf("stop: %v", err)
	}
	if got := countingMod.stopped.Load(); got != 1 {
		t.Fatalf("модуль остановлен %d раз, ожидался один", got)
	}
}
