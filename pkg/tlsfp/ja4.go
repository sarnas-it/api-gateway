package tlsfp

import (
	"crypto/sha256"
	"encoding/hex"
)

// JA4 — отпечаток по формату FoxIO: устойчивее JA3, потому что сортирует
// списки, вырезает GREASE и учитывает ALPN.
//
// Вид: t13d1516h2_8daaf6152771_e5627efa2ab1
//
//	t — TLS поверх TCP («q» — QUIC), 13 — версия, d — SNI с доменом,
//	15 — шифров, 16 — расширений, h2 — ALPN. Дальше два sha256-префикса:
//	по шифрам и по расширениям (без SNI и ALPN) вместе с алгоритмами подписи.
func (h Hello) JA4() string { return h.ja4('t') }

// JA4QUIC — тот же отпечаток для ClientHello внутри QUIC: первый символ «q».
func (h Hello) JA4QUIC() string { return h.ja4('q') }

func (h Hello) ja4(proto byte) string {
	ciphers := h.sortedNoGREASE16(h.Ciphers)
	exts := h.sortedNoGREASE16(h.Extensions)

	var cbuf [1024]byte
	var ebuf [1024]byte
	cs := appendHex4List(cbuf[:0], ciphers, ',')
	cSum := sha256.Sum256(cs)

	// В _c не входят SNI и ALPN: они уже в _a, иначе отпечаток менялся бы
	// при смене домена или протокола у одного и того же клиента.
	es := ebuf[:0]
	var extCount int
	for _, e := range exts {
		if e == 0 || e == 16 {
			continue
		}
		if extCount > 0 {
			es = append(es, ',')
		}
		es = appendHex4(es, e)
		extCount++
	}
	if extCount > 0 {
		// Алгоритмы подписи идут в порядке появления, без сортировки.
		var sbuf [512]byte
		sigs := sbuf[:0]
		var sigCount int
		for _, s := range h.SigAlgs {
			if isGREASE(s) {
				continue
			}
			if sigCount > 0 {
				sigs = append(sigs, ',')
			}
			sigs = appendHex4(sigs, s)
			sigCount++
		}
		if sigCount > 0 {
			es = append(es, '_')
			es = append(es, sigs...)
		}
	}
	eSum := sha256.Sum256(es)

	var out [48]byte
	b := out[:0]
	b = append(b, proto)
	b = append(b, h.ja4Version()...)
	if h.HasSNI {
		b = append(b, 'd')
	} else {
		b = append(b, 'i')
	}
	b = appendCount2(b, len(ciphers))
	b = appendCount2(b, len(exts))
	b = appendALPN(b, h.ALPN)
	b = append(b, '_')
	if len(ciphers) == 0 {
		b = append(b, "000000000000"...)
	} else {
		b = hex.AppendEncode(b, cSum[:6])
	}
	b = append(b, '_')
	if extCount == 0 {
		b = append(b, "000000000000"...)
	} else {
		b = hex.AppendEncode(b, eSum[:6])
	}
	return string(b)
}

// ja4Version переводит версию TLS в два символа JA4_a. Приоритет — самая
// высокая версия из supported_versions (43), иначе Protocol Version.
func (h Hello) ja4Version() string {
	v := h.Version
	if h.supportedVersion != 0 {
		v = h.supportedVersion
	}
	switch v {
	case 0x0304:
		return "13"
	case 0x0303:
		return "12"
	case 0x0302:
		return "11"
	case 0x0301:
		return "10"
	case 0x0300:
		return "s3"
	case 0x0002:
		return "s2"
	case 0xfeff:
		return "d1"
	case 0xfefd:
		return "d2"
	case 0xfefc:
		return "d3"
	default:
		return "00"
	}
}

// appendALPN пишет первый и последний ASCII-символ первого ALPN. Если
// крайний байт не буква и не цифра — берутся крайние символы hex-записи
// значения, как требует спека.
func appendALPN(dst []byte, values []string) []byte {
	if len(values) == 0 || len(values[0]) == 0 {
		return append(dst, '0', '0')
	}
	a := values[0]
	first, last := a[0], a[len(a)-1]
	if isAlnumASCII(first) && isAlnumASCII(last) {
		return append(dst, first, last)
	}
	hexed := hex.EncodeToString([]byte(a))
	return append(dst, hexed[0], hexed[len(hexed)-1])
}

func isAlnumASCII(b byte) bool {
	return b >= '0' && b <= '9' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z'
}

// sortedNoGREASE16 копирует значения, вырезает GREASE и сортирует.
func (h Hello) sortedNoGREASE16(vals []uint16) []uint16 {
	out := make([]uint16, 0, len(vals))
	for _, v := range vals {
		if !isGREASE(v) {
			out = append(out, v)
		}
	}
	// Сортировка вставками: список короткий, а sort.Slice тянет reflect
	// и аллоцирует обёртку на каждый вызов.
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j] < out[j-1]; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

// isGREASE — значения 0x0a0a, 0x1a1a, ... 0xfafa, которые клиенты вставляют
// намеренно, чтобы сломать наивные парсеры. В отпечаток они не входят.
func isGREASE(v uint16) bool {
	return v&0x0f0f == 0x0a0a && byte(v>>8) == byte(v)
}
