package tlsfp

// Обёртка UDP для HTTP/3: отпечаток снимается с Initial-пакета, сам пакет
// уходит дальше без изменений.

import (
	"encoding/binary"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/net/ipv4"
)

// QUICRegistry хранит отпечатки по адресу клиента до первого запроса.
// Ключ — адрес: соединение QUIC одно на пару адресов до миграции.
type QUICRegistry struct {
	m sync.Map // string → *quicFP

	max int
	ttl time.Duration
	n   atomic.Int64
	// last — время последней уборки: просроченные записи убираются не только
	// при чтении, иначе брошенные handshake копятся без границы.
	last atomic.Int64
}

const (
	quicRegistryMax = 16384
	quicRegistryTTL = time.Minute
)

type quicFP struct {
	mu      sync.Mutex
	segs    []cryptoSegment // накопленные куски ClientHello: он может прийти в двух пакетах
	ja4     string
	ja3     string
	keyDCID []byte // DCID первого Initial: по нему выводятся ключи всех пакетов
	at      time.Time
}

// NewQUICRegistry создаёт реестр с жёстким пределом записей и TTL.
func NewQUICRegistry() *QUICRegistry {
	return &QUICRegistry{max: quicRegistryMax, ttl: quicRegistryTTL}
}

// Add складывает CRYPTO-сегменты по адресу и, если ClientHello собрался,
// считает отпечаток. Возвращает true, когда отпечаток готов.
func (r *QUICRegistry) Add(addr string, segs []cryptoSegment) bool {
	now := time.Now()
	r.sweep(now)
	f, ok := r.entry(addr, now)
	if !ok {
		return false
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.segs = mergeSegments(f.segs, segs)
	f.at = now
	rec, err := AssembleHello(f.segs)
	if err != nil {
		return false
	}
	h, err := ParseClientHello(rec)
	if err != nil {
		return false
	}
	f.ja4 = h.JA4QUIC()
	f.ja3 = sumMD5(h.String())
	return true
}

// entry возвращает запись адреса, создавая её в пределах лимита.
func (r *QUICRegistry) entry(addr string, now time.Time) (*quicFP, bool) {
	v, loaded := r.m.LoadOrStore(addr, &quicFP{at: now})
	if !loaded {
		if r.n.Add(1) > int64(r.max) {
			r.n.Add(-1)
			r.m.Delete(addr)
			return nil, false
		}
	}
	return v.(*quicFP), true
}

// RememberDCID запоминает DCID первого Initial клиента: по нему выводятся
// ключи последующих пакетов, у которых DCID уже серверный (RFC 9001 §5.2).
func (r *QUICRegistry) RememberDCID(addr string, dcid []byte) {
	if len(dcid) == 0 {
		return
	}
	now := time.Now()
	r.sweep(now)
	f, ok := r.entry(addr, now)
	if !ok {
		return
	}
	f.mu.Lock()
	if f.keyDCID == nil {
		f.keyDCID = append([]byte(nil), dcid...)
	}
	f.mu.Unlock()
}

// KeyDCID отдаёт DCID первого Initial клиента, если он запомнен и не протух.
func (r *QUICRegistry) KeyDCID(addr string) []byte {
	v, ok := r.m.Load(addr)
	if !ok {
		return nil
	}
	f := v.(*quicFP)
	f.mu.Lock()
	defer f.mu.Unlock()
	if time.Since(f.at) > r.ttl {
		return nil
	}
	return f.keyDCID
}

// sweep убирает записи старше TTL, не чаще раза в TTL.
func (r *QUICRegistry) sweep(now time.Time) {
	last := r.last.Load()
	ns := now.UnixNano()
	if ns-last < int64(r.ttl) {
		return
	}
	if !r.last.CompareAndSwap(last, ns) {
		return
	}
	r.m.Range(func(k, v any) bool {
		f := v.(*quicFP)
		f.mu.Lock()
		stale := now.Sub(f.at) > r.ttl
		f.mu.Unlock()
		if stale && r.m.CompareAndDelete(k, v) {
			r.n.Add(-1)
		}
		return true
	})
}

// mergeSegments объединяет куски по смещению: повторные Initial-пакеты
// приходят при потере и не должны дублировать или затирать данные.
func mergeSegments(dst, add []cryptoSegment) []cryptoSegment {
	out := append([]cryptoSegment(nil), dst...)
	for _, s := range add {
		skip := false
		for i, e := range out {
			if e.offset == s.offset {
				// Повтор с тем же смещением: длинный кусок заменяет короткий,
				// иначе навсегда остаётся дырка и hello не собирается.
				if len(s.data) > len(e.data) {
					out[i] = s
				}
				skip = true
				break
			}
			// Новый кусок целиком покрыт накопленным — дубль.
			if s.offset > e.offset && s.offset+uint64(len(s.data)) <= e.offset+uint64(len(e.data)) {
				skip = true
				break
			}
		}
		if !skip {
			out = append(out, s)
		}
	}
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j].offset < out[j-1].offset; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

// Set записывает отпечаток.
func (r *QUICRegistry) Set(addr, ja4, ja3 string) {
	now := time.Now()
	f, ok := r.entry(addr, now)
	if !ok {
		return
	}
	f.mu.Lock()
	f.segs = nil
	f.ja4, f.ja3, f.at = ja4, ja3, now
	f.mu.Unlock()
}

// Get отдаёт отпечаток и удаляет запись: он нужен одному соединению один раз.
func (r *QUICRegistry) Get(addr string) (ja4, ja3 string, ok bool) {
	v, loaded := r.m.LoadAndDelete(addr)
	if !loaded {
		return "", "", false
	}
	r.n.Add(-1)
	f := v.(*quicFP)
	f.mu.Lock()
	defer f.mu.Unlock()
	if time.Since(f.at) > r.ttl {
		return "", "", false
	}
	return f.ja4, f.ja3, true
}

// Len — сколько записей сейчас в реестре (для тестов и метрик).
func (r *QUICRegistry) Len() int { return int(r.n.Load()) }

// QUICListener оборачивает UDP-соединение: на каждом Initial-пакете считает
// отпечаток, остальные пакеты не трогает. Разбор идёт на копии данных.
type QUICListener struct {
	net.PacketConn
	reg      *QUICRegistry
	cache    *KeyCache
	batch    *ipv4.PacketConn
	onReject func(error)
	// parseInitial вынесен полем, чтобы тесты могли подменить разбор.
	parseInitial func([]byte, []byte) ([]byte, []cryptoSegment, error)
}

// NewQUICListener оборачивает PacketConn. onReject может быть nil.
func NewQUICListener(conn net.PacketConn, reg *QUICRegistry, onReject func(error)) *QUICListener {
	if reg == nil {
		reg = NewQUICRegistry()
	}
	if onReject == nil {
		onReject = func(error) {}
	}
	l := &QUICListener{PacketConn: conn, reg: reg, cache: NewKeyCache(), onReject: onReject}
	// ipv4.NewPacketConn требует net.Conn; реальный UDP-сокет им является,
	// тестовые заглушки — нет (им batch-путь и не нужен).
	if c, ok := conn.(interface {
		net.PacketConn
		net.Conn
	}); ok {
		l.batch = ipv4.NewPacketConn(c)
	}
	l.parseInitial = func(pkt, keyDCID []byte) ([]byte, []cryptoSegment, error) {
		return parseInitialWithKey(pkt, l.cache, keyDCID)
	}
	return l
}

// errNotUDP — нижележащее соединение не UDP: OOB-оптимизации недоступны.
var errNotUDP = errors.New("tlsfp: соединение не UDP")

// SetReadBuffer пробрасывает настройку буфера в настоящий сокет: quic-go
// ищет метод на том PacketConn, который ему дали. Без проксирования он не
// может выставить буферы (нужно мегабайты вместо сотен килобайт) и теряет
// пакеты под нагрузкой.
func (l *QUICListener) SetReadBuffer(n int) error {
	if c, ok := l.PacketConn.(interface{ SetReadBuffer(int) error }); ok {
		return c.SetReadBuffer(n)
	}
	return nil
}

// SetWriteBuffer — то же для отправки.
func (l *QUICListener) SetWriteBuffer(n int) error {
	if c, ok := l.PacketConn.(interface{ SetWriteBuffer(int) error }); ok {
		return c.SetWriteBuffer(n)
	}
	return nil
}

// SyscallConn, ReadMsgUDP и WriteMsgUDP делают обёртку OOBCapablePacketConn:
// иначе quic-go отключает batch-чтение, ECN и GSO и пишет предупреждение.
// Чтение через ReadMsgUDP тоже проходит через разбор — иначе отпечатков не
// было бы там, где quic-go выбрал OOB-путь.
func (l *QUICListener) SyscallConn() (syscall.RawConn, error) {
	c, ok := l.PacketConn.(syscall.Conn)
	if !ok {
		return nil, errNotUDP
	}
	return c.SyscallConn()
}

func (l *QUICListener) ReadMsgUDP(b, oob []byte) (n, oobn, flags int, addr *net.UDPAddr, err error) {
	c, ok := l.PacketConn.(interface {
		ReadMsgUDP([]byte, []byte) (int, int, int, *net.UDPAddr, error)
	})
	if !ok {
		return 0, 0, 0, nil, errNotUDP
	}
	n, oobn, flags, addr, err = c.ReadMsgUDP(b, oob)
	if err == nil && n > 0 {
		l.observe(b[:n], addr)
	}
	return n, oobn, flags, addr, err
}

func (l *QUICListener) WriteMsgUDP(b, oob []byte, addr *net.UDPAddr) (n, oobn int, err error) {
	c, ok := l.PacketConn.(interface {
		WriteMsgUDP([]byte, []byte, *net.UDPAddr) (int, int, error)
	})
	if !ok {
		return 0, 0, errNotUDP
	}
	return c.WriteMsgUDP(b, oob, addr)
}

// ReadBatch — batch-чтение для quic-go. Без него quic-go отказывается стартовать
// на OOBCapablePacketConn: нужен ровно один из интерфейсов — net.Conn или
// ReadBatch. Отпечаток снимается с каждого прочитанного пакета.
func (l *QUICListener) ReadBatch(ms []ipv4.Message, flags int) (int, error) {
	if l.batch == nil {
		return 0, errNotUDP
	}
	n, err := l.batch.ReadBatch(ms, flags)
	for i := 0; i < n; i++ {
		m := &ms[i]
		if len(m.Buffers) == 0 || m.N <= 0 {
			continue
		}
		l.observe(m.Buffers[0][:m.N], m.Addr)
	}
	return n, err
}

// Registry отдаёт реестр, чтобы обработчики искали отпечаток по адресу.
func (l *QUICListener) Registry() *QUICRegistry { return l.reg }

// ReadFrom читает датаграмму и, если это Initial, запоминает отпечаток.
func (l *QUICListener) ReadFrom(p []byte) (int, net.Addr, error) {
	n, addr, err := l.PacketConn.ReadFrom(p)
	if err != nil || n <= 0 || addr == nil {
		return n, addr, err
	}
	l.observe(p[:n], addr)
	return n, addr, nil
}

// observe разбирает Initial-пакет и складывает CRYPTO-сегменты по адресу.
func (l *QUICListener) observe(p []byte, addr net.Addr) {
	if len(p) < 5 || addr == nil {
		return
	}
	// Короткий заголовок — не Initial. У длинного тип Initial зависит от
	// версии: в v1 это 0, в v2 — 1.
	if !isInitialPacket(p, binary.BigEndian.Uint32(p[1:5])) {
		return
	}
	addrStr := addr.String()
	keyDCID := l.reg.KeyDCID(addrStr)
	dcid, segs, err := l.parseInitial(p, keyDCID)
	if len(keyDCID) == 0 && len(dcid) > 0 {
		l.reg.RememberDCID(addrStr, dcid)
	}
	if err != nil {
		l.onReject(err)
		return
	}
	// ClientHello может занимать несколько пакетов: складываем куски и
	// пытаемся собрать на каждом. Готовый отпечаток заберёт ConnContext.
	l.reg.Add(addrStr, segs)
}
