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
