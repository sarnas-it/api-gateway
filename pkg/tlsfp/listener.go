package tlsfp

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
)

// Fingerprinted — соединение, которое умеет отдать отпечаток.
//
// Значения появляются после первого чтения ClientHello: TLS-сервер читает его
// сам в своей горутине, и к моменту, когда запрос дошёл до обработчика, они уже
// готовы. Метод безопасен для параллельных вызовов.
type Fingerprinted interface {
	Fingerprint() (ja4, ja3 string)
}

// PeekListener оборачивает слушатель, но ничего не читает в Accept: иначе
// accept-loop блокируется до первого байта клиента. Разбор идёт лениво, при
// первом Read, который делает уже TLS-сервер в отдельной горутине.
type PeekListener struct {
	net.Listener
	onReject func(error)
}

// NewListener оборачивает слушатель. onReject может быть nil.
func NewListener(l net.Listener, onReject func(error)) *PeekListener {
	if onReject == nil {
		onReject = func(error) {}
	}
	return &PeekListener{Listener: l, onReject: onReject}
}

// Accept отдаёт соединение сразу, без чтения.
func (l *PeekListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &peekConn{Conn: c, onReject: l.onReject}, nil
}

// peekConn при первом Read забирает ClientHello целиком, считает отпечаток и
// отдаёт байты дальше без потерь.
type peekConn struct {
	net.Conn
	onReject func(error)

	done     atomic.Bool
	once     sync.Once
	buf      []byte
	ja4      string
	ja3      string
	parseErr error
}

// ensure разбирает ClientHello ровно один раз.
//
// Дедлайны соединения не трогаем: их выставляет http.Server (ReadTimeout), и
// именно они защищают от slowloris. Своё чтение здесь — то же, что сделал бы
// TLS-сервер, поэтому отдельный таймаут не нужен.
func (c *peekConn) ensure() {
	c.once.Do(func() {
		defer c.done.Store(true)

		var head [5]byte
		if _, err := io.ReadFull(c.Conn, head[:]); err != nil {
			c.parseErr = err
			c.onReject(err)
			return
		}
		c.buf = append(c.buf, head[:]...)
		recLen := int(binary.BigEndian.Uint16(head[3:5]))
		// Запись больше 64 КБ не бывает: защищаемся от мусора в первых байтах.
		if recLen <= 0 || recLen > 1<<16 {
			c.parseErr = errBadRecord
			c.onReject(errBadRecord)
			return
		}
		// Хвост читаем сразу в buf и при обрыве отдаём прочитанное TLS-серверу:
		// иначе медленный клиент получал бы «not a TLS handshake» вместо
		// собственного таймаута.
		start := len(c.buf)
		c.buf = append(c.buf, make([]byte, recLen)...)
		n, err := io.ReadFull(c.Conn, c.buf[start:])
		c.buf = c.buf[:start+n]
		if err != nil {
			c.parseErr = err
			c.onReject(err)
			return
		}

		h, err := ParseClientHello(c.buf)
		if err != nil {
			c.parseErr = err
			c.onReject(err)
			return
		}
		c.ja4 = h.JA4()
		c.ja3 = sumMD5(h.String())
	})
}

// Read отдаёт сначала прочитанные байты ClientHello, затем читает из соединения.
func (c *peekConn) Read(p []byte) (int, error) {
	if !c.done.Load() {
		c.ensure()
	}
	if len(c.buf) > 0 {
		n := copy(p, c.buf)
		c.buf = c.buf[n:]
		return n, nil
	}
	return c.Conn.Read(p)
}

// Fingerprint отдаёт отпечатки. К моменту вызова рукопожатие уже прочитало
// ClientHello, поэтому ensure не блокируется; если вызвать раньше — дождётся.
func (c *peekConn) Fingerprint() (string, string) {
	c.ensure()
	return c.ja4, c.ja3
}

type errString string

func (e errString) Error() string { return string(e) }

const errBadRecord = errString("tlsfp: некорректная запись ClientHello")

// ErrParse — ClientHello не разобран; отпечатка нет.
var ErrParse = errors.New("tlsfp: отпечаток недоступен")
