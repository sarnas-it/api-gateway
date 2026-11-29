package fingerprint

import (
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// TestHTTP3FingerprintEndToEnd — тот же путь на боевом клиенте: настоящий
// QUIC Initial, полное рукопожатие, X-JA4 в обработчике.
func TestHTTP3FingerprintEndToEnd(t *testing.T) {
	got := http3Fingerprint(t, nil, nil)
	if !strings.HasPrefix(got, "q13") {
		t.Fatalf("X-JA4 = %q, ожидался отпечаток QUIC", got)
	}
	t.Logf("JA4 по HTTP/3: %s", got)
}

// TestHTTP3FingerprintQUICv2 — тот же путь на QUIC v2: у Initial другой тип
// пакета, а ключи выводятся по другой соли и меткам (RFC 9369). Конфиги
// сервера и клиента разные: quic-go пишет в Config при старте, общий указатель
// — гонка.
func TestHTTP3FingerprintQUICv2(t *testing.T) {
	serverCfg := &quic.Config{Versions: []quic.Version{quic.Version2}}
	clientCfg := &quic.Config{Versions: []quic.Version{quic.Version2}}
	got := http3Fingerprint(t, serverCfg, clientCfg)
	if !strings.HasPrefix(got, "q13") {
		t.Fatalf("X-JA4 = %q, ожидался отпечаток QUIC", got)
	}
	t.Logf("JA4 по HTTP/3 (QUIC v2): %s", got)
}

func http3Fingerprint(t *testing.T, serverCfg, clientCfg *quic.Config) string {
	t.Helper()
	cert := selfSigned(t)
	m := newModule()

	gotCh := make(chan string, 1)
	handler := m.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotCh <- r.Header.Get("X-JA4")
		w.WriteHeader(http.StatusOK)
	}))

	ln, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Skipf("UDP недоступен: %v", err)
	}
	defer func() { _ = ln.Close() }()
	addr := ln.LocalAddr().String()

	srv := &http3.Server{
		TLSConfig:   &tls.Config{Certificates: []tls.Certificate{cert}},
		Handler:     handler,
		ConnContext: m.HTTP3ConnContext,
		QUICConfig:  serverCfg,
	}
	serveErr := make(chan error, 1)
	go func() { serveErr <- srv.Serve(m.WrapPacketConn(ln)) }()
	defer func() { _ = srv.Close() }()

	rt := &http3.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // тест
		QUICConfig:      clientCfg,
	}
	defer func() { _ = rt.Close() }()
	client := &http.Client{Transport: rt, Timeout: 5 * time.Second}

	resp, err := client.Get("https://" + addr + "/")
	if err != nil {
		// Ошибка сервера — это провал, а не песочница: именно так выглядел
		// случай, когда обёртка не давала quic-go стартовать.
		select {
		case serr := <-serveErr:
			if serr != nil && !errors.Is(serr, http.ErrServerClosed) {
				t.Fatalf("HTTP/3-сервер не поднялся: %v (клиент: %v)", serr, err)
			}
		default:
		}
		t.Skipf("HTTP/3-клиент не поднялся в песочнице: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("код = %d", resp.StatusCode)
	}
	select {
	case got := <-gotCh:
		if got == "" {
			t.Fatal("X-JA4 пуст: отпечаток QUIC не дошёл до обработчика")
		}
		return got
	case <-time.After(2 * time.Second):
		t.Fatal("обработчик не получил запрос")
		return ""
	}
}

// selfSigned — сертификат для локального теста.
func selfSigned(t *testing.T) tls.Certificate {
	t.Helper()
	certPEM, keyPEM, err := generateCert()
	if err != nil {
		t.Fatalf("сертификат: %v", err)
	}
	c, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("ключ: %v", err)
	}
	return c
}
