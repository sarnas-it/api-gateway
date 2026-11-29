package tlsfp

// Сборка отпечатков в буфер: без strconv и без промежуточных строк.

// appendUint дописывает число в буфер.
func appendUint(dst []byte, v int) []byte {
	if v == 0 {
		return append(dst, '0')
	}
	var tmp [20]byte
	i := len(tmp)
	for v > 0 {
		i--
		tmp[i] = byte('0' + v%10)
		v /= 10
	}
	return append(dst, tmp[i:]...)
}

// appendUintList дописывает числа через разделитель (формат JA3).
func appendUintList(dst []byte, vals []uint16, sep byte) []byte {
	for i, v := range vals {
		if i > 0 {
			dst = append(dst, sep)
		}
		dst = appendUint(dst, int(v))
	}
	return dst
}

const hexDigits = "0123456789abcdef"

// appendHex4 дописывает 16-битное значение четырьмя hex-символами в нижнем
// регистре — так JA4 кодирует шифры, расширения и алгоритмы подписи.
func appendHex4(dst []byte, v uint16) []byte {
	return append(dst,
		hexDigits[v>>12&0x0f],
		hexDigits[v>>8&0x0f],
		hexDigits[v>>4&0x0f],
		hexDigits[v&0x0f],
	)
}

// appendHex4List дописывает значения через разделитель в формате JA4.
func appendHex4List(dst []byte, vals []uint16, sep byte) []byte {
	for i, v := range vals {
		if i > 0 {
			dst = append(dst, sep)
		}
		dst = appendHex4(dst, v)
	}
	return dst
}

// appendCount2 — счётчик ровно из двух цифр; больше 99 записывается как «99»:
// столько значений в ClientHello не бывает.
func appendCount2(dst []byte, n int) []byte {
	if n > 99 {
		n = 99
	}
	return append(dst, byte('0'+n/10), byte('0'+n%10))
}
