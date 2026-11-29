package tlsfp

import (
	"encoding/hex"
	"net"
	"testing"
	"time"

	"golang.org/x/net/ipv4"
)

// fakePacketConn отдаёт заранее заданные датаграммы.
type fakePacketConn struct {
	pkts [][]byte
	addr net.Addr
}

func (f *fakePacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	if len(f.pkts) == 0 {
		return 0, nil, net.ErrClosed
	}
	n := copy(p, f.pkts[0])
	f.pkts = f.pkts[1:]
	return n, f.addr, nil
}
func (f *fakePacketConn) WriteTo(p []byte, a net.Addr) (int, error) { return len(p), nil }
func (f *fakePacketConn) Close() error                              { return nil }
func (f *fakePacketConn) LocalAddr() net.Addr                       { return f.addr }
func (f *fakePacketConn) SetDeadline(t time.Time) error             { return nil }
func (f *fakePacketConn) SetReadDeadline(t time.Time) error         { return nil }
func (f *fakePacketConn) SetWriteDeadline(t time.Time) error        { return nil }

func TestQUICListenerCapturesInitial(t *testing.T) {
	pkt, err := hex.DecodeString(rfcClientInitial)
	if err != nil {
		t.Fatal(err)
	}
	addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 4), Port: 5555}
	reg := NewQUICRegistry()
	ln := NewQUICListener(&fakePacketConn{pkts: [][]byte{pkt, {0x40, 1, 2, 3}}, addr: addr}, reg, nil)

	buf := make([]byte, 1500)
	if _, _, err := ln.ReadFrom(buf); err != nil {
		t.Fatal(err)
	}
	ja4, ja3, ok := reg.Get(addr.String())
	if !ok || ja4 == "" || ja3 == "" {
		t.Fatalf("отпечаток не записан: %q %q %v", ja4, ja3, ok)
	}

	// Второй пакет — короткий заголовок, отпечатка быть не должно.
	if _, _, err := ln.ReadFrom(buf); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := reg.Get(addr.String()); ok {
		t.Fatal("не-Initial пакет не должен давать отпечаток")
	}
}

func TestQUICRegistryLimitAndTTL(t *testing.T) {
	reg := NewQUICRegistry()
	reg.max = 2
	reg.ttl = 10 * time.Millisecond

	if reg.Add("a:1", []cryptoSegment{{offset: 0, data: []byte{1}}}) {
		t.Fatal("неполный hello не должен давать отпечаток")
	}
	reg.Add("b:2", []cryptoSegment{{offset: 0, data: []byte{1}}})
	reg.Add("c:3", []cryptoSegment{{offset: 0, data: []byte{1}}})
	if got := reg.Len(); got > reg.max {
		t.Fatalf("в реестре %d записей при пределе %d", got, reg.max)
	}

	// Записи старше TTL убираются ближайшей уборкой, даже если их никто не читал.
	time.Sleep(20 * time.Millisecond)
	reg.Add("d:4", []cryptoSegment{{offset: 0, data: []byte{1}}})
	if _, _, ok := reg.Get("a:1"); ok {
		t.Fatal("просроченная запись осталась в реестре")
	}
}

// batchConn — требование quic-go к OOBCapablePacketConn: помимо SyscallConn
// нужен либо net.Conn, либо ReadBatch, иначе HTTP/3 не стартует вовсе.
type readBatcher interface {
	ReadBatch([]ipv4.Message, int) (int, error)
}

var _ readBatcher = (*QUICListener)(nil)

func TestIsInitialPacketVersioned(t *testing.T) {
	v1Initial := []byte{0xc0, 0, 0, 0, 1}
	v1Handshake := []byte{0xd0, 0, 0, 0, 1}
	v2Initial := []byte{0x90, 0x6b, 0x33, 0x43, 0xcf}
	v2Handshake := []byte{0x80, 0x6b, 0x33, 0x43, 0xcf}

	if !isInitialPacket(v1Initial, quicVersion1) {
		t.Fatal("v1 Initial не распознан")
	}
	if isInitialPacket(v1Handshake, quicVersion1) {
		t.Fatal("v1 Handshake принят за Initial")
	}
	if !isInitialPacket(v2Initial, quicVersion2) {
		t.Fatal("v2 Initial не распознан: тип в v2 — 1")
	}
	if isInitialPacket(v2Handshake, quicVersion2) {
		t.Fatal("v2 Handshake принят за Initial")
	}
}

// ReadBatch — путь, которым quic-go читает пакеты на OOBCapablePacketConn:
// отпечаток должен сниматься и здесь, иначе на проде его не будет вовсе.
func TestQUICListenerReadBatch(t *testing.T) {
	pkt := mustHex(t, rfcClientInitial)
	ln, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Skipf("UDP недоступен: %v", err)
	}
	defer func() { _ = ln.Close() }()
	_ = ln.SetReadDeadline(time.Now().Add(2 * time.Second))

	reg := NewQUICRegistry()
	wrapped := NewQUICListener(ln, reg, nil)

	client, err := net.DialUDP("udp", nil, ln.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = client.Close() }()
	if _, err := client.Write(pkt); err != nil {
		t.Fatal(err)
	}

	msgs := []ipv4.Message{{Buffers: [][]byte{make([]byte, 1500)}}}
	n, err := wrapped.ReadBatch(msgs, 0)
	if err != nil {
		t.Fatalf("ReadBatch: %v", err)
	}
	if n != 1 || string(msgs[0].Buffers[0][:msgs[0].N]) != string(pkt) {
		t.Fatalf("прочитано %d пакетов, ожидался один без изменений", n)
	}
	if _, _, ok := reg.Get(msgs[0].Addr.String()); !ok {
		t.Fatal("отпечаток не снят на batch-пути")
	}
}

func TestRegistryRemembersFirstDCID(t *testing.T) {
	r := NewQUICRegistry()
	r.RememberDCID("a:1", []byte{1, 2, 3})
	r.RememberDCID("a:1", []byte{4, 5, 6})
	if got := r.KeyDCID("a:1"); string(got) != string([]byte{1, 2, 3}) {
		t.Fatalf("DCID = %x, ожидался первый", got)
	}
	if got := r.KeyDCID("b:2"); got != nil {
		t.Fatalf("для чужого адреса вернулся DCID %x", got)
	}
}
