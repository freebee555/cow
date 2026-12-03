package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"testing"
)

func buildTestClientHelloHandshake(sni string) []byte {
	var extBuf []byte
	if sni != "" {
		// SNI extension (0x0000): listLen(2) + type(1)=0x00 + nameLen(2) + name
		nameBytes := []byte(sni)
		listLen := 1 + 2 + len(nameBytes)
		extLen := 2 + listLen
		extBuf = append(extBuf, 0x00, 0x00)
		extBuf = append(extBuf, byte(extLen>>8), byte(extLen))
		extBuf = append(extBuf, byte(listLen>>8), byte(listLen))
		extBuf = append(extBuf, 0x00)
		extBuf = append(extBuf, byte(len(nameBytes)>>8), byte(len(nameBytes)))
		extBuf = append(extBuf, nameBytes...)
	}

	var body []byte
	body = append(body, 0x03, 0x03)             // legacy_version TLS 1.2
	body = append(body, make([]byte, 32)...)    // random
	body = append(body, 0x00)                   // session_id len
	body = append(body, 0x00, 0x02, 0x13, 0x01) // cipher_suites: TLS_AES_128_GCM_SHA256
	body = append(body, 0x01, 0x00)             // compression_methods: null
	body = append(body, byte(len(extBuf)>>8), byte(len(extBuf)))
	body = append(body, extBuf...)

	hs := make([]byte, 4+len(body))
	hs[0] = 0x01 // ClientHello
	hs[1] = byte(len(body) >> 16)
	hs[2] = byte(len(body) >> 8)
	hs[3] = byte(len(body))
	copy(hs[4:], body)
	return hs
}

func buildTestTLSRecord(hs []byte) []byte {
	rec := make([]byte, 5+len(hs))
	rec[0] = 0x16
	rec[1] = 0x03
	rec[2] = 0x01
	rec[3] = byte(len(hs) >> 8)
	rec[4] = byte(len(hs))
	copy(rec[5:], hs)
	return rec
}

func appendTestQUICVarint(dst []byte, v uint64) []byte {
	switch {
	case v <= 63:
		return append(dst, byte(v))
	case v <= 16383:
		return append(dst, byte(0x40|(v>>8)), byte(v))
	case v <= 1073741823:
		return append(dst, byte(0x80|(v>>24)), byte(v>>16), byte(v>>8), byte(v))
	default:
		var b [8]byte
		binary.BigEndian.PutUint64(b[:], v)
		b[0] |= 0xc0
		return append(dst, b[:]...)
	}
}

func buildTestQUICInitialPacket(t *testing.T, version uint32, dcid []byte, pn uint32, framesPayload []byte) []byte {
	t.Helper()

	var salt []byte
	var firstByte byte
	var keyLabel, ivLabel, hpLabel string
	switch version {
	case quicVersionV1:
		salt = quicV1InitialSalt
		firstByte = 0xc1 // Long header (1), fixed (1), type Initial (00), reserved (00), pnLen-1 (01 -> 2 bytes)
		keyLabel, ivLabel, hpLabel = "quic key", "quic iv", "quic hp"
	case quicVersionV2:
		salt = quicV2InitialSalt
		firstByte = 0xd1 // Long header (1), fixed (1), type v2 Initial (01), reserved (00), pnLen-1 (01 -> 2 bytes)
		keyLabel, ivLabel, hpLabel = "quicv2 key", "quicv2 iv", "quicv2 hp"
	default:
		t.Fatalf("unsupported test quic version %x", version)
	}

	const pnLen = 2
	var hdr []byte
	hdr = append(hdr, firstByte)
	var verBuf [4]byte
	binary.BigEndian.PutUint32(verBuf[:], version)
	hdr = append(hdr, verBuf[:]...)
	hdr = append(hdr, byte(len(dcid)))
	hdr = append(hdr, dcid...)
	hdr = append(hdr, 0x00) // empty SCID
	hdr = append(hdr, 0x00) // empty Token

	// Ensure pnOffset+4+16 sample fits: pad plaintext if too short.
	padded := make([]byte, len(framesPayload))
	copy(padded, framesPayload)
	for pnLen+len(padded) < 20 {
		padded = append(padded, 0x00)
	}
	payloadLen := uint64(pnLen + len(padded) + 16)
	hdr = appendTestQUICVarint(hdr, payloadLen)
	pnOffset := len(hdr)
	hdr = append(hdr, byte(pn>>8), byte(pn))

	initialSecret := hkdfExtractSHA256(salt, dcid)
	clientSecret := hkdfExpandLabelSHA256(initialSecret, "client in", nil, 32)
	key := hkdfExpandLabelSHA256(clientSecret, keyLabel, nil, 16)
	iv := hkdfExpandLabelSHA256(clientSecret, ivLabel, nil, 12)
	hp := hkdfExpandLabelSHA256(clientSecret, hpLabel, nil, 16)

	var nonce [12]byte
	copy(nonce[:], iv)
	var pnBuf [8]byte
	binary.BigEndian.PutUint64(pnBuf[:], uint64(pn))
	for i := 0; i < 8; i++ {
		nonce[4+i] ^= pnBuf[i]
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatalf("aes cipher: %v", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatalf("gcm: %v", err)
	}
	ciphertext := gcm.Seal(nil, nonce[:], padded, hdr)

	pkt := make([]byte, 0, len(hdr)+len(ciphertext))
	pkt = append(pkt, hdr...)
	pkt = append(pkt, ciphertext...)

	// Apply AES-ECB header protection
	hpCipher, err := aes.NewCipher(hp)
	if err != nil {
		t.Fatalf("hp cipher: %v", err)
	}
	var mask [16]byte
	sampleOffset := pnOffset + 4
	hpCipher.Encrypt(mask[:], pkt[sampleOffset:sampleOffset+16])
	pkt[0] ^= mask[0] & 0x0f
	for i := 0; i < pnLen; i++ {
		pkt[pnOffset+i] ^= mask[1+i]
	}
	return pkt
}

func appendCryptoFrame(dst []byte, offset uint64, data []byte) []byte {
	dst = append(dst, 0x06)
	dst = appendTestQUICVarint(dst, offset)
	dst = appendTestQUICVarint(dst, uint64(len(data)))
	return append(dst, data...)
}

func TestExtractTLSClientHelloSNI(t *testing.T) {
	rec := buildTestTLSRecord(buildTestClientHelloHandshake("Sub.Example.COM."))
	if host, ok := extractTLSClientHelloSNI(rec); !ok || host != "sub.example.com" {
		t.Fatalf("expected sub.example.com, got host=%q ok=%v", host, ok)
	}

	if !tlsClientHelloNeedMore(rec[:3]) {
		t.Fatal("expected partial TLS header to need more bytes")
	}
	if !tlsClientHelloNeedMore(rec[:10]) {
		t.Fatal("expected truncated TLS ClientHello record to need more bytes")
	}
	if tlsClientHelloNeedMore(rec) {
		t.Fatal("did not expect complete TLS ClientHello record to need more bytes")
	}
	if tlsClientHelloNeedMore([]byte("GET / HTTP/1.1\r\n")) {
		t.Fatal("did not expect HTTP request to match TLS prefix")
	}

	ipSNI := buildTestTLSRecord(buildTestClientHelloHandshake("1.1.1.1"))
	if host, ok := extractTLSClientHelloSNI(ipSNI); ok || host != "" {
		t.Fatalf("expected IP SNI to be rejected, got host=%q ok=%v", host, ok)
	}
	noSNI := buildTestTLSRecord(buildTestClientHelloHandshake(""))
	if host, ok := extractTLSClientHelloSNI(noSNI); ok || host != "" {
		t.Fatalf("expected empty SNI to return false, got host=%q ok=%v", host, ok)
	}
}

func TestExtractHTTPHost(t *testing.T) {
	req := []byte("GET /path HTTP/1.1\r\nUser-Agent: curl\r\nhOsT: Api.Example.Org:8443\r\n\r\n")
	if host, ok := extractHTTPHost(req); !ok || host != "api.example.org" {
		t.Fatalf("expected api.example.org, got host=%q ok=%v", host, ok)
	}
	if host, ok := extractHTTPHost([]byte("POST /submit HTTP/1.1\r\nHost: 192.168.1.1:80\r\n\r\n")); ok || host != "" {
		t.Fatalf("expected IP Host to be rejected, got host=%q ok=%v", host, ok)
	}
	if host, ok := extractHTTPHost([]byte("SSH-2.0-OpenSSH_9.0\r\nHost: fake.example.com\r\n")); ok || host != "" {
		t.Fatalf("expected non-HTTP traffic to return false, got host=%q ok=%v", host, ok)
	}
}

func TestExtractQUICInitialSNI(t *testing.T) {
	dcid := []byte{0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08}

	// 1. QUIC v1 single CRYPTO frame & caller buffer immutability
	hs1 := buildTestClientHelloHandshake("QUIC.Example.COM")
	pktV1 := buildTestQUICInitialPacket(t, quicVersionV1, dcid, 1, appendCryptoFrame(nil, 0, hs1))
	origCopy := append([]byte(nil), pktV1...)
	if host, ok := extractQUICInitialSNI(pktV1); !ok || host != "quic.example.com" {
		t.Fatalf("QUIC v1 SNI expected quic.example.com, got host=%q ok=%v", host, ok)
	}
	if !bytes.Equal(pktV1, origCopy) {
		t.Fatal("extractQUICInitialSNI mutated caller's packet slice")
	}

	// 2. QUIC v2 Initial packet
	hs2 := buildTestClientHelloHandshake("v2.Example.Org")
	pktV2 := buildTestQUICInitialPacket(t, quicVersionV2, dcid, 2, appendCryptoFrame(nil, 0, hs2))
	if host, ok := extractQUICInitialSNI(pktV2); !ok || host != "v2.example.org" {
		t.Fatalf("QUIC v2 SNI expected v2.example.org, got host=%q ok=%v", host, ok)
	}

	// 3. Split & out-of-order CRYPTO frames + ACK + PADDING
	hs3 := buildTestClientHelloHandshake("split-quic.example.net")
	mid := len(hs3) / 2
	var frames []byte
	frames = append(frames, 0x00, 0x00)       // PADDING
	frames = append(frames, 0x01)             // PING
	frames = append(frames, 0x02, 1, 0, 0, 0) // ACK (largest=1, delay=0, rangeCnt=0, firstRange=0)
	frames = appendCryptoFrame(frames, uint64(mid), hs3[mid:])
	frames = appendCryptoFrame(frames, 0, hs3[:mid])
	pktSplit := buildTestQUICInitialPacket(t, quicVersionV1, dcid, 7, frames)
	if host, ok := extractQUICInitialSNI(pktSplit); !ok || host != "split-quic.example.net" {
		t.Fatalf("split QUIC CRYPTO expected split-quic.example.net, got host=%q ok=%v", host, ok)
	}

	// 4. Tampered GCM tag must fail cleanly
	tampered := append([]byte(nil), pktV1...)
	tampered[len(tampered)-1] ^= 0xff
	if host, ok := extractQUICInitialSNI(tampered); ok || host != "" {
		t.Fatalf("expected tampered QUIC packet to fail, got host=%q ok=%v", host, ok)
	}

	// 5. Coalesced datagram (non-SNI Initial followed by SNI Initial)
	pktEmpty := buildTestQUICInitialPacket(t, quicVersionV1, dcid, 0, []byte{0x01})
	coalesced := append(pktEmpty, pktV1...)
	if host, ok := extractQUICInitialSNI(coalesced); !ok || host != "quic.example.com" {
		t.Fatalf("coalesced QUIC expected quic.example.com, got host=%q ok=%v", host, ok)
	}

	// 6. Random short / garbage packets
	if host, ok := extractQUICInitialSNI([]byte("not-quic")); ok || host != "" {
		t.Fatalf("expected garbage to fail, got host=%q ok=%v", host, ok)
	}
}
