package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"net"
	"sort"
	"strings"
)

const maxSniffHostLen = 253

func sanitizeSniffedHost(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	} else if !strings.ContainsAny(s, "[]") && strings.Count(s, ":") == 1 {
		s, _, _ = strings.Cut(s, ":")
	} else if strings.Contains(s, ":") {
		// Reject IPv6 literals or malformed multi-colon strings.
		return ""
	}
	s = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
	if len(s) == 0 || len(s) > maxSniffHostLen || !strings.Contains(s, ".") {
		return ""
	}
	if net.ParseIP(s) != nil {
		return ""
	}
	for _, label := range strings.Split(s, ".") {
		if len(label) == 0 || len(label) > 63 {
			return ""
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return ""
		}
		for i := 0; i < len(label); i++ {
			ch := label[i]
			if !((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '_') {
				return ""
			}
		}
	}
	return s
}

func tlsClientHelloNeedMore(b []byte) bool {
	if _, needMore := classifyTLSClientPrefix(b); needMore {
		return true
	}
	if !isTLSClientHello(b) {
		return false
	}
	recLen := int(b[3])<<8 | int(b[4])
	return recLen > 0 && recLen <= 16384 && len(b) < 5+recLen
}

// extractTLSClientHelloSNI parses a TLS Handshake record's ClientHello SNI extension.
func extractTLSClientHelloSNI(b []byte) (string, bool) {
	if !isTLSClientHello(b) {
		return "", false
	}
	recLen := int(b[3])<<8 | int(b[4])
	if recLen == 0 || recLen > 16384 {
		return "", false
	}
	end := 5 + recLen
	if end > len(b) {
		end = len(b)
	}
	return extractTLSHandshakeSNI(b[5:end])
}

// extractTLSHandshakeSNI parses a raw TLS ClientHello handshake message (without TLS record header).
func extractTLSHandshakeSNI(hs []byte) (string, bool) {
	// ClientHello header: type(1)=0x01 + length(3) + legacy_version(2) + random(32)
	if len(hs) < 4+2+32+1 || hs[0] != 0x01 {
		return "", false
	}
	hsLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
	end := 4 + hsLen
	if end > len(hs) {
		end = len(hs)
	}
	msg := hs[:end]
	pos := 4 + 2 + 32

	// Session ID
	if pos >= len(msg) {
		return "", false
	}
	sidLen := int(msg[pos])
	pos++
	if pos+sidLen > len(msg) {
		return "", false
	}
	pos += sidLen

	// Cipher suites
	if pos+2 > len(msg) {
		return "", false
	}
	csLen := int(binary.BigEndian.Uint16(msg[pos : pos+2]))
	pos += 2
	if csLen < 2 || csLen%2 != 0 || pos+csLen > len(msg) {
		return "", false
	}
	pos += csLen

	// Compression methods
	if pos >= len(msg) {
		return "", false
	}
	cmLen := int(msg[pos])
	pos++
	if cmLen < 1 || pos+cmLen > len(msg) {
		return "", false
	}
	pos += cmLen

	// Extensions
	if pos+2 > len(msg) {
		return "", false
	}
	extTotal := int(binary.BigEndian.Uint16(msg[pos : pos+2]))
	pos += 2
	extEnd := pos + extTotal
	if extEnd > len(msg) {
		extEnd = len(msg)
	}

	for pos+4 <= extEnd {
		extType := binary.BigEndian.Uint16(msg[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(msg[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > extEnd {
			break
		}
		if extType == 0x0000 { // server_name
			extData := msg[pos : pos+extLen]
			if len(extData) < 2 {
				return "", false
			}
			listLen := int(binary.BigEndian.Uint16(extData[:2]))
			if 2+listLen > len(extData) {
				listLen = len(extData) - 2
			}
			npos := 2
			for npos+3 <= 2+listLen {
				nameType := extData[npos]
				nameLen := int(binary.BigEndian.Uint16(extData[npos+1 : npos+3]))
				npos += 3
				if npos+nameLen > 2+listLen {
					break
				}
				if nameType == 0x00 {
					if host := sanitizeSniffedHost(string(extData[npos : npos+nameLen])); host != "" {
						return host, true
					}
					return "", false
				}
				npos += nameLen
			}
			return "", false
		}
		pos += extLen
	}
	return "", false
}

var httpSniffMethodPrefixes = [][]byte{
	[]byte("GET "),
	[]byte("POST "),
	[]byte("HEAD "),
	[]byte("PUT "),
	[]byte("DELETE "),
	[]byte("OPTIONS "),
	[]byte("PATCH "),
	[]byte("CONNECT "),
	[]byte("TRACE "),
}

func extractHTTPHost(b []byte) (string, bool) {
	if len(b) < 12 {
		return "", false
	}
	matchedMethod := false
	for _, prefix := range httpSniffMethodPrefixes {
		if bytes.HasPrefix(b, prefix) {
			matchedMethod = true
			break
		}
	}
	if !matchedMethod {
		return "", false
	}

	firstNL := bytes.IndexByte(b, '\n')
	if firstNL < 0 || firstNL+1 >= len(b) {
		return "", false
	}
	rest := b[firstNL+1:]
	for len(rest) > 0 {
		nl := bytes.IndexByte(rest, '\n')
		var line []byte
		if nl < 0 {
			line = rest
			rest = nil
		} else {
			line = rest[:nl]
			rest = rest[nl+1:]
		}
		line = bytes.TrimSuffix(line, []byte("\r"))
		if len(line) == 0 {
			break
		}
		if len(line) > 5 && strings.EqualFold(string(line[:5]), "host:") {
			if host := sanitizeSniffedHost(string(line[5:])); host != "" {
				return host, true
			}
			return "", false
		}
	}
	return "", false
}

const (
	quicVersionV1 uint32 = 0x00000001
	quicVersionV2 uint32 = 0x6b3343cf
)

var (
	quicV1InitialSalt = []byte{0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a}
	quicV2InitialSalt = []byte{0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9}
)

func readQUICVarint(b []byte) (val uint64, n int, ok bool) {
	if len(b) == 0 {
		return 0, 0, false
	}
	length := 1 << (b[0] >> 6)
	if len(b) < length {
		return 0, 0, false
	}
	switch length {
	case 1:
		return uint64(b[0] & 0x3f), 1, true
	case 2:
		return uint64(b[0]&0x3f)<<8 | uint64(b[1]), 2, true
	case 4:
		return uint64(b[0]&0x3f)<<24 | uint64(b[1])<<16 | uint64(b[2])<<8 | uint64(b[3]), 4, true
	case 8:
		v := uint64(b[0]&0x3f)<<56 |
			uint64(b[1])<<48 |
			uint64(b[2])<<40 |
			uint64(b[3])<<32 |
			uint64(b[4])<<24 |
			uint64(b[5])<<16 |
			uint64(b[6])<<8 |
			uint64(b[7])
		return v, 8, true
	default:
		return 0, 0, false
	}
}

func hkdfExtractSHA256(salt, ikm []byte) []byte {
	mac := hmac.New(sha256.New, salt)
	mac.Write(ikm)
	return mac.Sum(nil)
}

func hkdfExpandSHA256(prk, info []byte, outLen int) []byte {
	out := make([]byte, 0, outLen)
	var prev []byte
	for counter := byte(1); len(out) < outLen; counter++ {
		mac := hmac.New(sha256.New, prk)
		mac.Write(prev)
		mac.Write(info)
		mac.Write([]byte{counter})
		prev = mac.Sum(nil)
		need := outLen - len(out)
		if need > len(prev) {
			need = len(prev)
		}
		out = append(out, prev[:need]...)
	}
	return out
}

func hkdfExpandLabelSHA256(secret []byte, label string, context []byte, outLen int) []byte {
	fullLabel := "tls13 " + label
	hkdfLabel := make([]byte, 0, 2+1+len(fullLabel)+1+len(context))
	hkdfLabel = append(hkdfLabel, byte(outLen>>8), byte(outLen))
	hkdfLabel = append(hkdfLabel, byte(len(fullLabel)))
	hkdfLabel = append(hkdfLabel, fullLabel...)
	hkdfLabel = append(hkdfLabel, byte(len(context)))
	hkdfLabel = append(hkdfLabel, context...)
	return hkdfExpandSHA256(secret, hkdfLabel, outLen)
}

// extractQUICInitialSNI decrypts RFC 9001 (QUIC v1) or RFC 9369 (QUIC v2)
// Initial packets using the well-known salt and DCID, then parses ClientHello SNI.
// It never mutates the caller's packet slice.
func extractQUICInitialSNI(pkt []byte) (string, bool) {
	rem := pkt
	for packets := 0; packets < 4 && len(rem) >= 20; packets++ {
		host, consumed, ok := parseSingleQUICInitialSNI(rem)
		if ok {
			return host, true
		}
		if consumed <= 0 || consumed >= len(rem) {
			break
		}
		rem = rem[consumed:]
	}
	return "", false
}

func parseSingleQUICInitialSNI(pkt []byte) (host string, consumed int, ok bool) {
	if len(pkt) < 20 || (pkt[0]&0xC0) != 0xC0 {
		return "", 0, false
	}

	version := binary.BigEndian.Uint32(pkt[1:5])
	pktType := (pkt[0] & 0x30) >> 4
	var salt []byte
	var keyLabel, ivLabel, hpLabel string
	switch version {
	case quicVersionV1:
		if pktType != 0x00 {
			return "", 0, false
		}
		salt = quicV1InitialSalt
		keyLabel, ivLabel, hpLabel = "quic key", "quic iv", "quic hp"
	case quicVersionV2:
		if pktType != 0x01 {
			return "", 0, false
		}
		salt = quicV2InitialSalt
		keyLabel, ivLabel, hpLabel = "quicv2 key", "quicv2 iv", "quicv2 hp"
	default:
		return "", 0, false
	}

	pos := 5
	if pos >= len(pkt) {
		return "", 0, false
	}
	dcidLen := int(pkt[pos])
	pos++
	if dcidLen > 20 || pos+dcidLen > len(pkt) {
		return "", 0, false
	}
	dcid := pkt[pos : pos+dcidLen]
	pos += dcidLen

	if pos >= len(pkt) {
		return "", 0, false
	}
	scidLen := int(pkt[pos])
	pos++
	if scidLen > 20 || pos+scidLen > len(pkt) {
		return "", 0, false
	}
	pos += scidLen

	tokenLen, n, tokOK := readQUICVarint(pkt[pos:])
	if !tokOK {
		return "", 0, false
	}
	pos += n
	if tokenLen > uint64(len(pkt)-pos) {
		return "", 0, false
	}
	pos += int(tokenLen)

	payloadLen, n, lenOK := readQUICVarint(pkt[pos:])
	if !lenOK {
		return "", 0, false
	}
	pos += n
	pnOffset := pos
	if payloadLen < 20 || payloadLen > uint64(len(pkt)-pnOffset) {
		return "", 0, false
	}
	pktEnd := pnOffset + int(payloadLen)
	sampleOffset := pnOffset + 4
	if sampleOffset+16 > pktEnd {
		return "", pktEnd, false
	}

	initialSecret := hkdfExtractSHA256(salt, dcid)
	clientSecret := hkdfExpandLabelSHA256(initialSecret, "client in", nil, 32)
	key := hkdfExpandLabelSHA256(clientSecret, keyLabel, nil, 16)
	iv := hkdfExpandLabelSHA256(clientSecret, ivLabel, nil, 12)
	hp := hkdfExpandLabelSHA256(clientSecret, hpLabel, nil, 16)

	hpCipher, err := aes.NewCipher(hp)
	if err != nil {
		return "", pktEnd, false
	}
	var mask [16]byte
	hpCipher.Encrypt(mask[:], pkt[sampleOffset:sampleOffset+16])

	// Work on a copy of the header so we never mutate pkt.
	hdr := make([]byte, pnOffset+4)
	copy(hdr, pkt[:pnOffset+4])
	hdr[0] ^= mask[0] & 0x0f
	pnLen := int(hdr[0]&0x03) + 1
	if pnOffset+pnLen+16 > pktEnd {
		return "", pktEnd, false
	}

	var pn uint64
	for i := 0; i < pnLen; i++ {
		hdr[pnOffset+i] ^= mask[1+i]
		pn = (pn << 8) | uint64(hdr[pnOffset+i])
	}
	aad := hdr[:pnOffset+pnLen]

	var nonce [12]byte
	copy(nonce[:], iv)
	var pnBuf [8]byte
	binary.BigEndian.PutUint64(pnBuf[:], pn)
	for i := 0; i < 8; i++ {
		nonce[4+i] ^= pnBuf[i]
	}

	aesBlock, err := aes.NewCipher(key)
	if err != nil {
		return "", pktEnd, false
	}
	gcm, err := cipher.NewGCM(aesBlock)
	if err != nil {
		return "", pktEnd, false
	}
	plain, err := gcm.Open(nil, nonce[:], pkt[pnOffset+pnLen:pktEnd], aad)
	if err != nil {
		return "", pktEnd, false
	}

	cryptoData, ok := reassembleQUICCryptoFrames(plain)
	if !ok {
		return "", pktEnd, false
	}
	if host, ok := extractTLSHandshakeSNI(cryptoData); ok {
		return host, pktEnd, true
	}
	return "", pktEnd, false
}

type quicCryptoChunk struct {
	offset int
	data   []byte
}

func reassembleQUICCryptoFrames(plain []byte) ([]byte, bool) {
	const maxCryptoSpan = 16384
	var chunks []quicCryptoChunk
	pos := 0
	for pos < len(plain) {
		ft := plain[pos]
		pos++
		switch ft {
		case 0x00: // PADDING
			for pos < len(plain) && plain[pos] == 0x00 {
				pos++
			}
		case 0x01: // PING
			continue
		case 0x02, 0x03: // ACK / ACK_ECN
			nextPos, ok := skipQUICAckFrame(plain[pos:], ft == 0x03)
			if !ok {
				pos = len(plain)
				break
			}
			pos += nextPos
		case 0x06: // CRYPTO
			off, n1, ok1 := readQUICVarint(plain[pos:])
			if !ok1 {
				pos = len(plain)
				break
			}
			pos += n1
			clen, n2, ok2 := readQUICVarint(plain[pos:])
			if !ok2 || clen > uint64(len(plain)-pos-n2) {
				pos = len(plain)
				break
			}
			pos += n2
			if off > maxCryptoSpan || clen > maxCryptoSpan || off+clen > maxCryptoSpan {
				pos += int(clen)
				continue
			}
			chunks = append(chunks, quicCryptoChunk{
				offset: int(off),
				data:   plain[pos : pos+int(clen)],
			})
			pos += int(clen)
		default:
			pos = len(plain)
		}
	}
	if len(chunks) == 0 {
		return nil, false
	}
	if len(chunks) == 1 && chunks[0].offset == 0 {
		return chunks[0].data, true
	}
	sort.Slice(chunks, func(i, j int) bool {
		return chunks[i].offset < chunks[j].offset
	})
	if chunks[0].offset != 0 {
		return nil, false
	}
	assembled := make([]byte, 0, 512)
	for _, c := range chunks {
		if c.offset > len(assembled) {
			break
		}
		overlap := len(assembled) - c.offset
		if overlap < len(c.data) {
			assembled = append(assembled, c.data[overlap:]...)
		}
	}
	return assembled, len(assembled) > 0
}

func skipQUICAckFrame(b []byte, hasECN bool) (int, bool) {
	pos := 0
	for i := 0; i < 4; i++ {
		_, n, ok := readQUICVarint(b[pos:])
		if !ok {
			return 0, false
		}
		pos += n
	}
	// Re-read ackRangeCount from field index 2
	p := 0
	var rangeCount uint64
	for i := 0; i < 3; i++ {
		v, n, _ := readQUICVarint(b[p:])
		if i == 2 {
			rangeCount = v
		}
		p += n
	}
	if rangeCount > 64 {
		return 0, false
	}
	for i := uint64(0); i < rangeCount; i++ {
		if _, n, ok := readQUICVarint(b[pos:]); !ok {
			return 0, false
		} else {
			pos += n
		}
		if _, n, ok := readQUICVarint(b[pos:]); !ok {
			return 0, false
		} else {
			pos += n
		}
	}
	if hasECN {
		for i := 0; i < 3; i++ {
			if _, n, ok := readQUICVarint(b[pos:]); !ok {
				return 0, false
			} else {
				pos += n
			}
		}
	}
	return pos, true
}
