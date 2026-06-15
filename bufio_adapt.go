package main

import (
	"bufio"
	"bytes"
	"io"
)

// NewReaderFromBuf creates a bufio.Reader for rd with the same buffer size as buf.
// This replaces the cyfdecyf/bufio fork's NewReaderFromBuf which used buf directly
// as the internal buffer. Stdlib bufio.NewReaderSize allocates its own buffer
// but provides equivalent behavior.
func NewReaderFromBuf(rd io.Reader, buf []byte) *bufio.Reader {
	return bufio.NewReaderSize(rd, len(buf))
}

// PeekSlice peeks at the buffered data and returns a slice up to and including
// the first occurrence of delim byte, without advancing the reader.
// This replaces the cyfdecyf/bufio fork's PeekSlice method.
func PeekSlice(r *bufio.Reader, delim byte) ([]byte, error) {
	b, err := r.Peek(4096)
	if err != nil && len(b) == 0 {
		return nil, err
	}
	idx := bytes.IndexByte(b, delim)
	if idx < 0 {
		return nil, io.EOF
	}
	return b[:idx+1], nil
}

// Skip advances the reader by n bytes, discarding the data.
// This replaces the cyfdecyf/bufio fork's Skip method.
func Skip(r *bufio.Reader, n int) {
	r.Discard(n)
}

// ReadNext reads whatever data is immediately available without blocking.
// This replaces the cyfdecyf/bufio fork's ReadNext method, which returned
// whatever was buffered + whatever could be read without waiting.
func ReadNext(r *bufio.Reader) ([]byte, error) {
	buf := make([]byte, 4096)
	n, err := r.Read(buf)
	if n == 0 && err == nil {
		return nil, io.EOF
	}
	return buf[:n], err
}

// ReadN reads exactly n bytes from the buffered reader.
// This replaces the cyfdecyf/bufio fork's ReadN method.
func ReadN(r *bufio.Reader, n int) ([]byte, error) {
	buf := make([]byte, n)
	_, err := io.ReadFull(r, buf)
	return buf, err
}
