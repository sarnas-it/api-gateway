package tlsfp

import (
	"encoding/hex"
	"strings"
	"testing"
)

// rfcClientInitial — защищённый Initial-пакет клиента из RFC 9001, A.2.
// DCID: 8394c8f03e515708, внутри ClientHello с SNI example.com.
var rfcClientInitial = strings.Join([]string{
	"c000000001088394c8f03e5157080000449e7b9aec34d1b1c98dd7689fb8ec11" +
		"d242b123dc9bd8bab936b47d92ec356c0bab7df5976d27cd449f63300099f399" +
		"1c260ec4c60d17b31f8429157bb35a1282a643a8d2262cad67500cadb8e7378c" +
		"8eb7539ec4d4905fed1bee1fc8aafba17c750e2c7ace01e6005f80fcb7df6212" +
		"30c83711b39343fa028cea7f7fb5ff89eac2308249a02252155e2347b63d58c5" +
		"457afd84d05dfffdb20392844ae812154682e9cf012f9021a6f0be17ddd0c208" +
		"4dce25ff9b06cde535d0f920a2db1bf362c23e596d11a4f5a6cf3948838a3aec" +
		"4e15daf8500a6ef69ec4e3feb6b1d98e610ac8b7ec3faf6ad760b7bad1db4ba3" +
		"485e8a94dc250ae3fdb41ed15fb6a8e5eba0fc3dd60bc8e30c5c4287e53805db" +
		"059ae0648db2f64264ed5e39be2e20d82df566da8dd5998ccabdae053060ae6c" +
		"7b4378e846d29f37ed7b4ea9ec5d82e7961b7f25a9323851f681d582363aa5f8" +
		"9937f5a67258bf63ad6f1a0b1d96dbd4faddfcefc5266ba6611722395c906556" +
		"be52afe3f565636ad1b17d508b73d8743eeb524be22b3dcbc2c7468d54119c74" +
		"68449a13d8e3b95811a198f3491de3e7fe942b330407abf82a4ed7c1b311663a" +
		"c69890f4157015853d91e923037c227a33cdd5ec281ca3f79c44546b9d90ca00" +
		"f064c99e3dd97911d39fe9c5d0b23a229a234cb36186c4819e8b9c5927726632" +
		"291d6a418211cc2962e20fe47feb3edf330f2c603a9d48c0fcb5699dbfe58964" +
		"25c5bac4aee82e57a85aaf4e2513e4f05796b07ba2ee47d80506f8d2c25e50fd" +
		"14de71e6c418559302f939b0e1abd576f279c4b2e0feb85c1f28ff18f58891ff" +
		"ef132eef2fa09346aee33c28eb130ff28f5b766953334113211996d20011a198" +
		"e3fc433f9f2541010ae17c1bf202580f6047472fb36857fe843b19f5984009dd" +
		"c324044e847a4f4a0ab34f719595de37252d6235365e9b84392b061085349d73" +
		"203a4a13e96f5432ec0fd4a1ee65accdd5e3904df54c1da510b0ff20dcc0c77f" +
		"cb2c0e0eb605cb0504db87632cf3d8b4dae6e705769d1de354270123cb11450e" +
		"fc60ac47683d7b8d0f811365565fd98c4c8eb936bcab8d069fc33bd801b03ade" +
		"a2e1fbc5aa463d08ca19896d2bf59a071b851e6c239052172f296bfb5e724047" +
		"90a2181014f3b94a4e97d117b438130368cc39dbb2d198065ae3986547926cd2" +
		"162f40a29f0c3c8745c0f50fba3852e566d44575c29d39a03f0cda721984b6f4" +
		"40591f355e12d439ff150aab7613499dbd49adabc8676eef023b15b65bfc5ca0" +
		"6948109f23f350db82123535eb8a7433bdabcb909271a6ecbcb58b936a88cd4e" +
		"8f2e6ff5800175f113253d8fa9ca8885c2f552e657dc603f252e1a8e308f76f0" +
		"be79e2fb8f5d5fbbe2e30ecadd220723c8c0aea8078cdfcb3868263ff8f09400" +
		"54da48781893a7e49ad5aff4af300cd804a6b6279ab3ff3afb64491c85194aab" +
		"760d58a606654f9f4400e8b38591356fbf6425aca26dc85244259ff2b19c41b9" +
		"f96f3ca9ec1dde434da7d2d392b905ddf3d1f9af93d1af5950bd493f5aa731b4" +
		"056df31bd267b6b90a079831aaf579be0a39013137aac6d404f518cfd4684064" +
		"7e78bfe706ca4cf5e9c5453e9f7cfd2b8b4c8d169a44e55c88d4a9a7f9474241" +
		"e221af44860018ab0856972e194cd934",
}, "")

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("hex: %v", err)
	}
	return b
}

func TestParseInitialRFCVector(t *testing.T) {
	pkt := mustHex(t, rfcClientInitial)
	dcid, segs, err := ParseInitial(pkt)
	if err != nil {
		t.Fatalf("разбор: %v", err)
	}
	if got := hex.EncodeToString(dcid); got != "8394c8f03e515708" {
		t.Fatalf("DCID = %s", got)
	}
	if len(segs) != 1 {
		t.Fatalf("сегментов CRYPTO = %d", len(segs))
	}
	rec, err := AssembleHello(segs)
	if err != nil {
		t.Fatalf("сборка: %v", err)
	}
	h, err := ParseClientHello(rec)
	if err != nil {
		t.Fatalf("разбор ClientHello: %v", err)
	}
	if h.ServerName != "example.com" {
		t.Fatalf("SNI = %q, ожидалось example.com", h.ServerName)
	}
	if h.JA4() == "" {
		t.Fatal("JA4 пуст")
	}
}

func TestParseInitialRejectsShortPacket(t *testing.T) {
	if _, _, err := ParseInitial([]byte{0xc0, 0x00}); err == nil {
		t.Fatal("огрызок должен отвергаться")
	}
}

func TestParseInitialRejectsShortHeaderVersion(t *testing.T) {
	// Короткий заголовок (0x40) — не Initial.
	if _, _, err := ParseInitial([]byte{0x40, 0, 0, 0, 1}); err == nil {
		t.Fatal("короткий заголовок должен отвергаться")
	}
}

func BenchmarkParseInitial(b *testing.B) {
	pkt, err := hex.DecodeString(strings.ReplaceAll(rfcClientInitial, "\n", ""))
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		dcid, segs, err := ParseInitial(pkt)
		if err != nil {
			b.Fatal(err)
		}
		_ = dcid
		if _, err := AssembleHello(segs); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkFullPath — весь путь, как в проде: разбор, сборка, ClientHello, JA4.
func BenchmarkFullPath(b *testing.B) {
	pkt, err := hex.DecodeString(rfcClientInitial)
	if err != nil {
		b.Fatal(err)
	}
	reg := NewQUICRegistry()
	cache := NewKeyCache()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, segs, err := ParseInitialCached(pkt, cache)
		if err != nil {
			b.Fatal(err)
		}
		reg.Add("127.0.0.1:1", segs)
	}
}

// CRYPTO после ACK: второй Initial quic-go обычно содержит ACK, и раньше
// разбор на нём останавливался, теряя ClientHello.
func TestParseFramesACKBeforeCrypto(t *testing.T) {
	ack := []byte{0x02, 0x01, 0x00, 0x00, 0x00}
	crypto := []byte{0x06, 0x00, 0x04, 1, 2, 3, 4}

	for name, frames := range map[string][]byte{
		"ACK+CRYPTO": append(append([]byte{}, ack...), crypto...),
		"CRYPTO+ACK": append(append([]byte{}, crypto...), ack...),
	} {
		segs, err := parseFrames(frames)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(segs) != 1 || string(segs[0].data) != string(crypto[3:]) {
			t.Fatalf("%s: сегменты = %+v, ожидался один CRYPTO", name, segs)
		}
	}
}

// Повтор CRYPTO с тем же смещением и большей длиной должен заменить короткий
// кусок, иначе ClientHello не собирается никогда.
func TestMergeSegmentsLongerWins(t *testing.T) {
	got := mergeSegments(
		[]cryptoSegment{{offset: 0, data: []byte{1, 2, 3}}},
		[]cryptoSegment{{offset: 0, data: []byte{1, 2, 3, 4, 5}}},
	)
	if len(got) != 1 || len(got[0].data) != 5 {
		t.Fatalf("сегменты = %+v, ожидался один длиной 5", got)
	}
	// Короткий повтор не должен затирать длинный.
	got = mergeSegments(got, []cryptoSegment{{offset: 0, data: []byte{1}}})
	if len(got) != 1 || len(got[0].data) != 5 {
		t.Fatalf("короткий повтор затёр длинный: %+v", got)
	}
}

func TestInitialKeysV2(t *testing.T) {
	if string(initialSalt(quicVersion2)) == string(initialSalt(quicVersion1)) {
		t.Fatal("для QUIC v2 нужна своя соль")
	}
	if got := initialLabel(quicVersion2, "key"); got != "quicv2 key" {
		t.Fatalf("метка v2 = %q", got)
	}
	if got := initialLabel(quicVersion1, "key"); got != "quic key" {
		t.Fatalf("метка v1 = %q", got)
	}
}

// appendVarint пишет QUIC varint (RFC 9000 §16).
func appendVarint(dst []byte, v uint64) []byte {
	switch {
	case v < 1<<6:
		return append(dst, byte(v))
	case v < 1<<14:
		return append(dst, 0x40|byte(v>>8), byte(v))
	case v < 1<<30:
		return append(dst, 0x80|byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
	default:
		return append(dst, 0xc0|byte(v>>56), byte(v>>48), byte(v>>40), byte(v>>32),
			byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
	}
}

// buildClientInitial шифрует CRYPTO с hello в Initial: в заголовок пишется
// headerDCID, ключи выводятся из keyDCID. Так выглядит второй Initial клиента,
// у которого DCID уже серверный.
func buildClientInitial(t *testing.T, headerDCID, keyDCID, helloRecord []byte) []byte {
	t.Helper()
	hs := helloRecord[5:] // handshake без TLS-заголовка записи

	frame := []byte{0x06} // CRYPTO
	frame = appendVarint(frame, 0)
	frame = appendVarint(frame, uint64(len(hs)))
	frame = append(frame, hs...)

	keys, err := deriveInitial(quicVersion1, keyDCID)
	if err != nil {
		t.Fatalf("ключи: %v", err)
	}

	const pn = 1
	pkt := []byte{0xc0, 0x00, 0x00, 0x00, 0x01} // long header, Initial, pn len 1
	pkt = append(pkt, byte(len(headerDCID)))
	pkt = append(pkt, headerDCID...)
	pkt = append(pkt, 0x00) // scidLen
	pkt = append(pkt, 0x00) // tokenLen
	pkt = appendVarint(pkt, uint64(1+len(frame)+16))
	pnOffset := len(pkt)
	pkt = append(pkt, pn)

	var nonce [12]byte
	copy(nonce[:], keys.iv[:])
	nonce[len(nonce)-1] ^= pn
	pkt = append(pkt, keys.aead.Seal(nil, nonce[:], frame, pkt)...)

	var mask [16]byte
	keys.hp.Encrypt(mask[:], pkt[pnOffset+4:pnOffset+20])
	pkt[0] ^= mask[0] & 0x0f
	pkt[pnOffset] ^= mask[1]
	return pkt
}

// Второй Initial клиента приходит с DCID сервера: ключи для него выводятся из
// DCID первого пакета, иначе расшифровка падает и отпечатка нет.
func TestSecondInitialUsesFirstDCID(t *testing.T) {
	hello := buildHello()
	firstDCID := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	serverDCID := []byte{9, 9, 9, 9}
	pkt := buildClientInitial(t, serverDCID, firstDCID, hello)

	if _, _, err := parseInitialWithKey(pkt, nil, nil); err == nil {
		t.Fatal("пакет с серверным DCID расшифровался без ключа первого Initial")
	}

	dcid, segs, err := parseInitialWithKey(pkt, nil, firstDCID)
	if err != nil {
		t.Fatalf("ключи первого Initial: %v", err)
	}
	if string(dcid) != string(serverDCID) {
		t.Fatalf("DCID = %x", dcid)
	}
	rec, err := AssembleHello(segs)
	if err != nil {
		t.Fatalf("сборка: %v", err)
	}
	if string(rec) != string(hello) {
		t.Fatal("ClientHello собран с потерями")
	}
}
