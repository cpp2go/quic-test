package quic

import (
	"io"
	"testing"
)

func TestStreamOverlappingReassembly(t *testing.T) {
	s := newStream(0, nil)
	s.handleStreamData(4, []byte("efgh"), true)
	s.handleStreamData(2, []byte("cdef"), false)
	if s.finRead {
		t.Fatal("FIN before missing prefix")
	}
	s.handleStreamData(0, []byte("abcd"), false)
	data, err := io.ReadAll(s)
	if err != nil || string(data) != "abcdefgh" {
		t.Fatalf("got %q, %v", data, err)
	}
}

func TestServerStreamID(t *testing.T) {
	c := &Connection{perspective: 1, streams: make(map[StreamID]*Stream), logf: func(string, ...interface{}) {}}
	s, err := c.OpenStream()
	if err != nil || s.StreamID() != 1 {
		t.Fatalf("got %v, %v", s, err)
	}
}
