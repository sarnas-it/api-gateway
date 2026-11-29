package tlsfp

import (
	"encoding/binary"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// buildHello собирает ClientHello: тест не зависит ни от сети, ни от версии Go.
func buildHello() []byte { return buildHelloVersions(0x0304) }

// buildHelloVersions — то же, но с явным списком supported_versions.
func buildHelloVersions(versions ...uint16) []byte {
	var ext []byte
	vs := []byte{byte(len(versions) * 2)}
	for _, v := range versions {
		vs = append(vs, byte(v>>8), byte(v))
	}
	addExt := func(typ uint16, data []byte) {
		var hdr [4]byte
		binary.BigEndian.PutUint16(hdr[0:2], typ)
		binary.BigEndian.PutUint16(hdr[2:4], uint16(len(data)))
		ext = append(ext, hdr[:]...)
		ext = append(ext, data...)
	}
	addExt(0, []byte{0x00, 0x0b, 0x00, 0x00, 0x08, 'e', 'x', 'a', 'm', 'p', 'l', 'e', '.'})
	addExt(16, []byte{0x00, 0x03, 0x02, 'h', '2'})         // ALPN: h2
	addExt(43, vs)                                         // supported_versions
	addExt(10, []byte{0x00, 0x04, 0x1a, 0x1a, 0x00, 0x1d}) // GREASE + x25519
	addExt(11, []byte{0x01, 0x00})

	body := []byte{0x03, 0x03}
	body = append(body, make([]byte, 32)...)
	body = append(body, 0x00)
	body = append(body, 0x00, 0x04, 0x0a, 0x0a, 0x13, 0x01) // GREASE + TLS_AES_128_GCM
	body = append(body, 0x01, 0x00)
	var extLen [2]byte
	binary.BigEndian.PutUint16(extLen[:], uint16(len(ext)))
	body = append(body, extLen[:]...)
	body = append(body, ext...)

	hs := append([]byte{0x01, 0x00, 0x00, 0x00}, body...)
	hs[1] = byte(len(body) >> 16)
	hs[2] = byte(len(body) >> 8)
	hs[3] = byte(len(body))

	rec := append([]byte{0x16, 0x03, 0x01, 0x00, 0x00}, hs...)
	rec[3] = byte(len(hs) >> 8)
	rec[4] = byte(len(hs))
	return rec
}

func TestParseClientHello(t *testing.T) {
	h, err := ParseClientHello(buildHello())
	if err != nil {
		t.Fatalf("разбор: %v", err)
	}
	if h.Version != 0x0303 {
		t.Fatalf("версия = %x", h.Version)
	}
	if len(h.Ciphers) != 2 {
		t.Fatalf("шифры = %v", h.Ciphers)
	}
	if len(h.Curves) != 2 {
		t.Fatalf("кривые = %v", h.Curves)
	}
	if len(h.Extensions) != 5 {
		t.Fatalf("расширения = %v", h.Extensions)
	}
	if len(h.ALPN) != 1 || h.ALPN[0] != "h2" {
		t.Fatalf("ALPN = %v", h.ALPN)
	}
}

func TestJA3MatchesKnownString(t *testing.T) {
	want := "771,2570-4865,0-16-43-10-11,6682-29,0"
	h, err := ParseClientHello(buildHello())
	if err != nil {
		t.Fatal(err)
	}
	if got := h.String(); got != want {
		t.Fatalf("строка JA3 = %q, ожидалось %q", got, want)
	}
	sum, err := JA3(buildHello())
	if err != nil {
		t.Fatal(err)
	}
	if len(sum) != 32 {
		t.Fatalf("хеш = %q", sum)
	}
}

func TestRejectsGarbage(t *testing.T) {
	if _, err := ParseClientHello([]byte("GET / HTTP/1.1\r\n\r\n")); err == nil {
		t.Fatal("HTTP-запрос не должен разбираться как ClientHello")
	}
	if _, err := ParseClientHello([]byte{0x16}); err == nil {
		t.Fatal("обрезанная запись должна отвергаться")
	}
}

// pipeListener отдаёт одно соединение: так тест обходится без сети.
type pipeListener struct {
	conn net.Conn
	done chan struct{}
}

func (l *pipeListener) Accept() (net.Conn, error) {
	if l.conn == nil {
		<-l.done
		return nil, net.ErrClosed
	}
	c := l.conn
	l.conn = nil
	return c, nil
}
func (l *pipeListener) Close() error   { return nil }
func (l *pipeListener) Addr() net.Addr { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)} }

func TestListenerCapturesHello(t *testing.T) {
	serverConn, clientConn := net.Pipe()
	ln := &pipeListener{conn: serverConn, done: make(chan struct{})}
	peek := NewListener(ln, nil)

	hello := buildHello()
	go func() {
		_, _ = clientConn.Write(hello)
	}()

	conn, err := peek.Accept()
	if err != nil {
		t.Fatalf("accept: %v", err)
	}

	fp, ok := conn.(Fingerprinted)
	if !ok {
		t.Fatal("соединение не отдаёт отпечаток")
	}
	ja4, ja3 := fp.Fingerprint()
	if ja4 == "" || ja3 == "" {
		t.Fatalf("отпечатки пусты: %q %q", ja4, ja3)
	}

	// Соединение должно отдавать уже прочитанные байты: TLS-сервер не увидит дыру.
	buf := make([]byte, len(hello))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("чтение после replay: %v", err)
	}
	if string(buf) != string(hello) {
		t.Fatal("байты ClientHello потерялись при replay")
	}
}

func TestJA4Prefix(t *testing.T) {
	h, err := ParseClientHello(buildHello())
	if err != nil {
		t.Fatal(err)
	}
	got := h.JA4()
	// t + 13 + d (SNI есть) + 01 шифр (GREASE вырезан) + 05 расширений + h2
	wantPrefix := "t13d0105h2_"
	if len(got) < len(wantPrefix) || got[:len(wantPrefix)] != wantPrefix {
		t.Fatalf("префикс JA4 = %q, ожидался %q", got, wantPrefix)
	}
	parts := strings.Split(got, "_")
	if len(parts) != 3 {
		t.Fatalf("формат JA4 = %q", got)
	}
	for _, p := range parts[1:] {
		if len(p) != 12 {
			t.Fatalf("хеш в JA4 = %q, ожидались 12 символов", p)
		}
	}
}

func TestJA4IgnoresGREASE(t *testing.T) {
	withGREASE, err := ParseClientHello(buildHello())
	if err != nil {
		t.Fatal(err)
	}
	clean := withGREASE
	clean.Ciphers = []uint16{0x1301}
	clean.Curves = []uint16{0x1d}
	if withGREASE.JA4() != clean.JA4() {
		t.Fatal("GREASE не должен влиять на JA4")
	}
}

// GREASE в supported_versions больше 0x0304: без вырезания Chrome получал бы
// версию 1.2 в отпечатке.
func TestJA4VersionIgnoresGREASE(t *testing.T) {
	h, err := ParseClientHello(buildHelloVersions(0x4a4a, 0x0304, 0x0303))
	if err != nil {
		t.Fatal(err)
	}
	if h.supportedVersion != 0x0304 {
		t.Fatalf("supportedVersion = %#x, ожидалось 0x0304", h.supportedVersion)
	}
	if got := h.JA4(); !strings.HasPrefix(got, "t13") {
		t.Fatalf("JA4 = %q, ожидалась версия 13", got)
	}
}

func TestJA4ALPN(t *testing.T) {
	h := Hello{
		Version: 0x0303, supportedVersion: 0x0304, HasSNI: true,
		Ciphers: []uint16{0x1301}, Extensions: []uint16{0, 16, 43},
		ALPN: []string{"http/1.1"},
	}
	if got := h.JA4(); !strings.HasPrefix(got, "t13d0103h1_") {
		t.Fatalf("ALPN http/1.1 в JA4 = %q, ожидался префикс t13d0103h1_", got)
	}
	h.ALPN = []string{"h"}
	if got := h.JA4(); !strings.HasPrefix(got, "t13d0103hh_") {
		t.Fatalf("однобуквенный ALPN в JA4 = %q, ожидался префикс t13d0103hh_", got)
	}
	h.ALPN = nil
	if got := h.JA4(); !strings.HasPrefix(got, "t13d010300_") {
		t.Fatalf("без ALPN в JA4 = %q, ожидался префикс t13d010300_", got)
	}
}

// JA4_c — расширения (без SNI и ALPN) плюс алгоритмы подписи в порядке появления.
func TestJA4ExtensionHashUsesSigAlgs(t *testing.T) {
	h := Hello{
		Version: 0x0303, supportedVersion: 0x0304, HasSNI: true,
		Ciphers: []uint16{0x1301}, Extensions: []uint16{0, 13, 16, 43},
	}
	noSigs := h.JA4()
	h.SigAlgs = []uint16{0x0403, 0x0804}
	withSigs := h.JA4()
	if noSigs == withSigs {
		t.Fatal("алгоритмы подписи не вошли в JA4_c")
	}
	h.SigAlgs = []uint16{0x0804, 0x0403}
	if h.JA4() == withSigs {
		t.Fatal("порядок алгоритмов подписи должен влиять на JA4_c")
	}
}

func TestJA4EmptyListsGiveZeros(t *testing.T) {
	h := Hello{Version: 0x0303}
	const want = "t12i000000_000000000000_000000000000"
	if got := h.JA4(); got != want {
		t.Fatalf("JA4 без списков = %q, ожидалось %q", got, want)
	}
}

func TestJA4QUICPrefix(t *testing.T) {
	h, err := ParseClientHello(buildHello())
	if err != nil {
		t.Fatal(err)
	}
	if got := h.JA4QUIC(); !strings.HasPrefix(got, "q13d") {
		t.Fatalf("JA4 для QUIC = %q, ожидался префикс q13d", got)
	}
}

// deadlineConn запоминает, трогала ли обёртка дедлайн: его выставляет
// http.Server, и обнуление открывало slowloris.
type deadlineConn struct {
	net.Conn
	sets int
}

func (d *deadlineConn) SetReadDeadline(time.Time) error {
	d.sets++
	return nil
}

func TestListenerDoesNotTouchDeadline(t *testing.T) {
	serverConn, clientConn := net.Pipe()
	dc := &deadlineConn{Conn: serverConn}
	ln := &pipeListener{conn: dc, done: make(chan struct{})}
	peek := NewListener(ln, nil)

	hello := buildHello()
	go func() { _, _ = clientConn.Write(hello) }()

	conn, err := peek.Accept()
	if err != nil {
		t.Fatalf("accept: %v", err)
	}
	buf := make([]byte, len(hello))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("чтение: %v", err)
	}
	if dc.sets != 0 {
		t.Fatalf("обёртка выставила дедлайн %d раз", dc.sets)
	}
}

// Клиент, оборвавший hello на середине, должен получить свои байты обратно:
// иначе TLS-сервер отвечает «not a TLS handshake» вместо собственного таймаута.
func TestListenerKeepsPartialHello(t *testing.T) {
	serverConn, clientConn := net.Pipe()
	ln := &pipeListener{conn: serverConn, done: make(chan struct{})}
	peek := NewListener(ln, nil)

	part := buildHello()[:20]
	go func() {
		_, _ = clientConn.Write(part)
		_ = clientConn.Close()
	}()

	conn, err := peek.Accept()
	if err != nil {
		t.Fatalf("accept: %v", err)
	}
	buf := make([]byte, 64)
	n, _ := conn.Read(buf)
	if n == 0 || string(buf[:n]) != string(part) {
		t.Fatalf("прочитано %q (%d байт), ожидалось %q", buf[:n], n, part)
	}
}

// Пример из спеки FoxIO: те же списки шифров, расширений и алгоритмов подписи
// дают эталонный отпечаток. Это проверка формата, а не только формы строки.
func TestJA4SpecVector(t *testing.T) {
	h := Hello{
		Version: 0x0303, supportedVersion: 0x0304, HasSNI: true,
		Ciphers: []uint16{
			0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9,
			0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
		},
		Extensions: []uint16{
			0x001b, 0x0000, 0x0033, 0x0010, 0x4469, 0x0017, 0x002d, 0x000d,
			0x0005, 0x0023, 0x0012, 0x002b, 0xff01, 0x000b, 0x000a, 0x0015,
		},
		SigAlgs: []uint16{0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601},
		ALPN:    []string{"h2"},
	}
	const want = "t13d1516h2_8daaf6152771_e5627efa2ab1"
	if got := h.JA4(); got != want {
		t.Fatalf("JA4 = %q, ожидался эталон спеки %q", got, want)
	}
}
