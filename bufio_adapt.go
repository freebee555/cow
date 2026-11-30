package main

import (
	"bufio"
	"io"
	"sync"
)

var bufioReaderPool = sync.Pool{
	New: func() any {
		return bufio.NewReaderSize(nil, httpBufSize)
	},
}

// getBufioReader borrows a pooled *bufio.Reader (sized to httpBufSize) and
// resets it to read from rd.
func getBufioReader(rd io.Reader) *bufio.Reader {
	br := bufioReaderPool.Get().(*bufio.Reader)
	br.Reset(rd)
	return br
}

// putBufioReader detaches the underlying io.Reader and returns br to the pool.
func putBufioReader(br *bufio.Reader) {
	if br == nil {
		return
	}
	br.Reset(nil)
	bufioReaderPool.Put(br)
}
