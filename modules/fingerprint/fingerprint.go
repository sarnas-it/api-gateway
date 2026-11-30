// Package fingerprint прокидывает отпечаток TLS-клиента (JA4 и JA3) в заголовки
// запроса к апстриму.
//
// Модуль подключается при сборке xgate: если его нет в бинарнике, шлюз не
// оборачивает слушатель и не тратит на отпечатки ни байта.
package fingerprint

import (
	"context"
	"crypto/tls"
	"expvar"
	"net"
	"net/http"
	"sync"
	"time"

	"code.sarnas.ru/api-gateway/pkg/plugin"
	"code.sarnas.ru/api-gateway/pkg/tlsfp"

	"github.com/quic-go/quic-go"
)

type ctxKey struct{}

// sourceGateway — значение заголовка источника: отпечаток посчитал шлюз.
const sourceGateway = "gateway"

// Метрики отказов: видны в /metrics (expvar) рядом с остальными счётчиками.
var (
	metricDenied     = expvar.NewInt("fingerprint_denied_total")
	metricLimited    = expvar.NewInt("fingerprint_limited_total")
	metricTrap       = expvar.NewInt("fingerprint_trap_total")
	metricBannedHits = expvar.NewInt("fingerprint_banned_total")
)

// fpValues — готовые значения заголовков. READ ONLY: создаются один раз на
// соединение и только читаются дальше, поэтому не пулятся — пул потребовал бы
// вернуть срез, пока на него ещё смотрят заголовки.
type fpValues struct {
	ja4v []string
	ja3v []string
	srcv []string
}

// holder живёт в контексте соединения. Отпечаток появляется после первого
// чтения ClientHello, поэтому срезы собираются лениво — при первом запросе,
// когда рукопожатие уже прошло.
type holder struct {
	f    tlsfp.Fingerprinted
	once sync.Once
	v    fpValues
}

func (h *holder) values() *fpValues {
	h.once.Do(func() {
		if h.f == nil {
			return
		}
		ja4, ja3 := h.f.Fingerprint()
		if ja4 != "" {
			h.v.ja4v = []string{ja4}
		}
		if ja3 != "" {
			h.v.ja3v = []string{ja3}
		}
		if ja4 != "" || ja3 != "" {
			h.v.srcv = []string{sourceGateway}
		}
	})
	return &h.v
}

type module struct {
	enabled bool
	// quic — отпечатки HTTP/3 по адресу клиента: снимаются с Initial-пакета
	// до того, как quic-go его разберёт.
	quic    *tlsfp.QUICRegistry
	header4 string
	header3 string
	headerS string
	// канонические имена считаются один раз: на горячем пути не должно быть
	// ни одной лишней аллокации от http.Header.Set
	c4 string
	c3 string
	cs string
	// policy — правила deny/ловушек/лимита; пустая конфигурация ничего не
	// делает и не стоит ни одной проверки на запрос.
	policy policyConfig
	bans   *banList
	limits *ja4Limiters
	state  *stateStore
}

func (*module) Name() string { return "fingerprint" }

// Configure читает plugins.fingerprint.* из конфига шлюза.
func (m *module) Configure(cfg map[string]string) error {
	m.header4 = cfg["ja4_header"]
	if m.header4 == "" {
		m.header4 = "X-JA4"
	}
	m.header3 = cfg["ja3_header"]
	if m.header3 == "" {
		m.header3 = "X-JA3"
	}
	m.headerS = cfg["source_header"]
	if m.headerS == "" {
		m.headerS = "X-FP-Source"
	}
	m.enabled = cfg["enabled"] != "false"
	p, err := parsePolicyConfig(cfg)
	if err != nil {
		return err
	}
	m.policy = p
	m.bans = newBanList(time.Now)
	m.limits = newJA4Limiters(p.rps, p.burst)
	if p.stateFile != "" {
		m.state = newStateStore(p.stateFile, m.bans)
		m.state.load()
		m.state.start()
	}
	m.quic = tlsfp.NewQUICRegistry()
	m.c4 = http.CanonicalHeaderKey(m.header4)
	m.c3 = http.CanonicalHeaderKey(m.header3)
	m.cs = http.CanonicalHeaderKey(m.headerS)
	return nil
}

// WrapListener читает ClientHello до TLS и считает отпечатки.
func (m *module) WrapListener(ln net.Listener) net.Listener {
	if !m.enabled {
		return ln
	}
	return tlsfp.NewListener(ln, nil)
}

// WrapPacketConn оборачивает UDP: на Initial-пакете считается отпечаток,
// сам пакет уходит дальше без изменений.
func (m *module) WrapPacketConn(c net.PacketConn) net.PacketConn {
	if !m.enabled {
		return c
	}
	if m.quic == nil {
		m.quic = tlsfp.NewQUICRegistry()
	}
	return tlsfp.NewQUICListener(c, m.quic, nil)
}

// HTTP3ConnContext достаёт отпечаток, снятый с Initial-пакета, по адресу
// клиента. В QUIC нет рукопожатия TLS в том виде, в каком оно есть в TCP,
// поэтому ключ — адрес, а не соединение.
func (m *module) HTTP3ConnContext(ctx context.Context, c *quic.Conn) context.Context {
	if !m.enabled || m.quic == nil || c == nil {
		return ctx
	}
	return m.http3Context(ctx, c.RemoteAddr().String())
}

// http3Context вынесен из HTTP3ConnContext ради теста: quic.Conn руками не собрать.
func (m *module) http3Context(ctx context.Context, addr string) context.Context {
	if !m.enabled || m.quic == nil {
		return ctx
	}
	ja4, ja3, ok := m.quic.Get(addr)
	if !ok || (ja4 == "" && ja3 == "") {
		// ClientHello не собрался — отпечатка нет, а не пустой заголовок.
		return ctx
	}
	v := fpValues{srcv: []string{sourceGateway}}
	if ja4 != "" {
		v.ja4v = []string{ja4}
	}
	if ja3 != "" {
		v.ja3v = []string{ja3}
	}
	return context.WithValue(ctx, ctxKey{}, &holder{v: v})
}

// ConnContext кладёт отпечаток в контекст соединения: один раз на соединение,
// без карт и мьютексов. Запросы берут готовое значение из контекста.
func (m *module) ConnContext(ctx context.Context, c net.Conn) context.Context {
	if !m.enabled {
		return ctx
	}
	tc, ok := c.(*tls.Conn)
	if !ok {
		return ctx
	}
	f, ok := tc.NetConn().(tlsfp.Fingerprinted)
	if !ok {
		return ctx
	}
	return context.WithValue(ctx, ctxKey{}, &holder{f: f})
}

// Stop сбрасывает баны на диск и останавливает писателя. Вызывается ядром
// перед выходом: иначе баны за последнее окно дебаунса терялись бы при
// штатном рестарте.
func (m *module) Stop() {
	m.state.close()
}

// ban ставит бан и сообщает о нём один раз — в файл состояния и в хуки.
func (m *module) ban(key banKey, kind, value, reason, ip, path string) {
	until, created := m.bans.ban(key, m.policy.banFor)
	if !created {
		return
	}
	m.state.touch()
	plugin.PublishEvent("fingerprint.ban", map[string]any{
		"kind":   kind,
		"value":  value,
		"reason": reason,
		"ip":     ip,
		"path":   path,
		"until":  until,
	})
}

// Wrap проставляет заголовки. Заголовки от клиента вырезаются всегда: иначе
// любой пришлёт свой X-JA4 и выдаст себя за браузер.
func (m *module) Wrap(next http.Handler) http.Handler {
	// Заголовки пишутся прямо в карту по заранее канонизированным именам:
	// Header.Set на каждом запросе — это аллокация на каждое имя.
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		delete(r.Header, m.c4)
		delete(r.Header, m.c3)
		delete(r.Header, m.cs)

		var v fpValues
		if h, ok := r.Context().Value(ctxKey{}).(*holder); ok {
			// values() один раз на соединение; дальше — только чтение.
			v = *h.values()
		}
		var ja4, ja3 string
		if len(v.ja4v) > 0 {
			ja4 = v.ja4v[0]
		}
		if len(v.ja3v) > 0 {
			ja3 = v.ja3v[0]
		}

		// Проверки политики не отменяют заголовки отпечатка: апстрим на
		// health/metrics (exclude_paths) тоже должен видеть, кто пришёл.
		if m.policy.active() {
			reqPath := cleanPath(r.URL.Path)
			if !m.policy.excluded(reqPath) {
				ip := remoteIP(r)
				if m.bans.banned(banKey{banKindIP, ip}) || (ja4 != "" && m.bans.banned(banKey{banKindJA4, ja4})) {
					metricBannedHits.Add(1)
					http.Error(w, "клиент заблокирован", http.StatusForbidden)
					return
				}
				if m.policy.trapped(reqPath) {
					metricTrap.Add(1)
					m.ban(banKey{banKindIP, ip}, "ip", ip, "trap", ip, reqPath)
					if ja4 != "" {
						m.ban(banKey{banKindJA4, ja4}, "ja4", ja4, "trap", ip, reqPath)
					}
					// 404 без тела: не подтверждаем, что путь вообще есть.
					w.WriteHeader(http.StatusNotFound)
					return
				}
				if m.policy.denied(ja4, ja3) {
					metricDenied.Add(1)
					http.Error(w, "отпечаток клиента запрещён", http.StatusForbidden)
					return
				}
				if !m.limits.allow(ja4) {
					metricLimited.Add(1)
					w.Header().Set("Retry-After", "1")
					http.Error(w, "слишком много запросов", http.StatusTooManyRequests)
					return
				}
			}
		}

		if len(v.ja4v) > 0 {
			r.Header[m.c4] = v.ja4v
		}
		if len(v.ja3v) > 0 {
			r.Header[m.c3] = v.ja3v
		}
		if len(v.srcv) > 0 {
			r.Header[m.cs] = v.srcv
		}
		next.ServeHTTP(w, r)
	})
}

// newModule задаёт дефолты до Configure: модуль обязан работать и без секции
// plugins.fingerprint. Пустые имена превратились бы в запись заголовка "".
func newModule() *module {
	m := &module{enabled: true, header4: "X-JA4", header3: "X-JA3", headerS: "X-FP-Source"}
	m.quic = tlsfp.NewQUICRegistry()
	m.bans = newBanList(time.Now)
	m.c4 = http.CanonicalHeaderKey(m.header4)
	m.c3 = http.CanonicalHeaderKey(m.header3)
	m.cs = http.CanonicalHeaderKey(m.headerS)
	return m
}

func init() { plugin.Register(newModule()) }

// NewModule отдаёт настроенный модуль вне init: нужен стендам и тестам,
// которые собирают сервер руками.
func NewModule() *module { return newModule() }
