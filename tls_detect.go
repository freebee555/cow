package main

import (
	"bytes"
	"fmt"
)

// isTLSClientHello reports whether b begins with a TLS ClientHello handshake record.
func isTLSClientHello(b []byte) bool {
	return len(b) >= 6 &&
		b[0] == 0x16 && // ContentType: Handshake
		b[1] == 0x03 && // TLS major version 3 (SSL 3.0 / TLS 1.0-1.3)
		b[2] <= 0x04 &&
		b[5] == 0x01 // HandshakeType: ClientHello
}

// classifyTLSClientPrefix classifies an initial chunk of client bytes as a
// TLS ClientHello (true, false), non-TLS (false, false), or too short to decide (false, true).
func classifyTLSClientPrefix(b []byte) (isTLS bool, needMore bool) {
	if len(b) == 0 {
		return false, true
	}
	if b[0] != 0x16 {
		return false, false
	}
	if len(b) == 1 {
		return false, true
	}
	if b[1] != 0x03 {
		return false, false
	}
	if len(b) == 2 {
		return false, true
	}
	if b[2] > 0x04 {
		return false, false
	}
	if len(b) < 6 {
		return false, true
	}
	return b[5] == 0x01, false
}

// tlsPrefixSniffer buffers up to the first 6 client-to-server bytes across TCP segments
// to determine whether a tunnel begins with a TLS ClientHello.
type tlsPrefixSniffer struct {
	buf     [6]byte
	n       int
	decided bool
	isTLS   bool
}

func (s *tlsPrefixSniffer) Feed(chunk []byte) (confirmedTLS bool, decidedNonTLS bool) {
	if s.decided || len(chunk) == 0 {
		return false, false
	}
	copied := copy(s.buf[s.n:], chunk)
	s.n += copied
	isTLS, needMore := classifyTLSClientPrefix(s.buf[:s.n])
	if !needMore {
		s.decided = true
		s.isTLS = isTLS
		return isTLS, !isTLS
	}
	return false, false
}

// isSafeReplayableTLSClientHello reports whether b contains only an initial
// TLS ClientHello handshake record (plus optional TLS 1.3 ChangeCipherSpec),
// rejecting buffers that include TLS 0-RTT Application Data (0x17) or trailing ambiguous bytes.
func isSafeReplayableTLSClientHello(b []byte) bool {
	if !isTLSClientHello(b) {
		return false
	}
	const maxTLSRecordPayload = 18432 // RFC 8446 max record length + cipher overhead

	recLen := int(b[3])<<8 | int(b[4])
	if recLen == 0 || recLen > maxTLSRecordPayload {
		return false
	}
	pos := 5 + recLen
	if pos >= len(b) {
		return true
	}
	for pos < len(b) {
		if len(b)-pos < 5 {
			// Incomplete record header after ClientHello: cannot verify it isn't 0-RTT AppData.
			return false
		}
		ct := b[pos]
		// Only allow Handshake (0x16) or ChangeCipherSpec (0x14); reject AppData (0x17) and alerts.
		if ct != 0x16 && ct != 0x14 {
			return false
		}
		if b[pos+1] != 0x03 || b[pos+2] > 0x04 {
			return false
		}
		rlen := int(b[pos+3])<<8 | int(b[pos+4])
		if rlen == 0 || rlen > maxTLSRecordPayload {
			return false
		}
		pos += 5 + rlen
	}
	return true
}

// detectTLSHijackServerReply inspects the first bytes returned by a direct server
// in response to a TLS ClientHello. It flags middlebox plaintext HTTP/HTML
// injection, unexpected TLS fatal alerts, or non-TLS payloads.
func detectTLSHijackServerReply(b []byte) (bool, string) {
	if len(b) == 0 {
		return false, ""
	}
	if len(b) >= 7 && b[0] == 0x15 && b[1] == 0x03 && b[2] <= 0x04 && b[5] == 0x02 {
		return true, fmt.Sprintf("tls-server-alert-%d", b[6])
	}
	if bytes.HasPrefix(b, []byte("HTTP/")) ||
		bytes.HasPrefix(b, []byte("<html")) ||
		bytes.HasPrefix(b, []byte("<HTML")) ||
		bytes.HasPrefix(b, []byte("<!doc")) ||
		bytes.HasPrefix(b, []byte("<!DOC")) {
		return true, "tls-plaintext-http-hijack"
	}
	if b[0] != 0x16 {
		return true, fmt.Sprintf("tls-invalid-record-0x%02x", b[0])
	}
	if len(b) >= 3 && (b[1] != 0x03 || b[2] > 0x04) {
		return true, "tls-invalid-version"
	}
	return false, ""
}

// detectTLSClientCertAlert checks if the client sent an unencrypted TLS Fatal
// Alert indicating certificate or SNI rejection (e.g. MITM proxy certificate).
func detectTLSClientCertAlert(b []byte) (bool, byte) {
	if len(b) < 7 {
		return false, 0
	}
	if b[0] != 0x15 || b[1] != 0x03 || b[2] > 0x04 ||
		b[3] != 0x00 || b[4] != 0x02 || b[5] != 0x02 {
		return false, 0
	}
	desc := b[6]
	switch desc {
	case 42, // bad_certificate
		43,  // unsupported_certificate
		44,  // certificate_revoked
		45,  // certificate_expired
		46,  // certificate_unknown
		48,  // unknown_ca
		112, // unrecognized_name
		113: // bad_cert_status_response
		return true, desc
	default:
		return false, 0
	}
}
