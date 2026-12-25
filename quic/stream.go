package quic

import (
	"context"
	"io"
	"sync"
	"time"

	"quic-test/quic/protocol"
)

// StreamID is the type for stream identifiers.
type StreamID = protocol.StreamID

// Stream provides bidirectional QUIC stream I/O.
type Stream struct {
	streamID protocol.StreamID
	conn     *Connection

	mu            sync.Mutex
	readBuf       []byte
	readCond      *sync.Cond
	writeCond     *sync.Cond
	closed        bool
	reset         bool
	readDeadline  time.Time
	writeDeadline time.Time
	writeErr      error

	// Flow control
	readOffset  protocol.ByteCount
	writeOffset protocol.ByteCount
	maxData     protocol.ByteCount // max data we can send
	readMaxData protocol.ByteCount // max data remote can send

	// Out-of-order reassembly
	reassemblyOffset protocol.ByteCount            // 下一个期望的 QUIC 流偏移量
	pending          map[protocol.ByteCount][]byte // offset → data
	pendingFn        bool                          // pending FIN

	finalSize protocol.ByteCount
	finRead   bool
	finSent   bool
}

func newStream(streamID protocol.StreamID, conn *Connection) *Stream {
	s := &Stream{
		finalSize:   -1,
		streamID:    streamID,
		conn:        conn,
		maxData:     1048576, // initial flow control limit (1MB)
		readMaxData: 1048576, // initial flow control limit (1MB)
		pending:     make(map[protocol.ByteCount][]byte),
	}
	s.readCond = sync.NewCond(&s.mu)
	s.writeCond = sync.NewCond(&s.mu)
	return s
}

// StreamID returns the stream ID.
func (s *Stream) StreamID() protocol.StreamID {
	return s.streamID
}

// Read reads data from the stream.
func (s *Stream) Read(b []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	for {
		// Check for EOF
		if s.finRead && len(s.readBuf) == 0 {
			return 0, io.EOF
		}
		if s.reset {
			return 0, io.ErrUnexpectedEOF
		}
		if s.closed && len(s.readBuf) == 0 {
			return 0, io.EOF
		}

		if len(s.readBuf) > 0 {
			n := copy(b, s.readBuf)
			s.readBuf = s.readBuf[n:]
			s.readOffset += protocol.ByteCount(n)
			return n, nil
		}

		// 阻塞前发送流控更新，每次递增保证重复发送时值不断增大
		if s.reassemblyOffset > 0 {
			s.readMaxData += 1048576
			s.conn.sendMaxStreamData(s.streamID, s.readMaxData)
		}

		// 定时唤醒防止死锁：有 deadline 用 deadline，否则每 100ms
		wakeDelay := 100 * time.Millisecond
		if !s.readDeadline.IsZero() {
			wakeDelay = time.Until(s.readDeadline)
		}
		go func(d time.Duration) {
			timer := time.NewTimer(d)
			<-timer.C
			timer.Stop()
			s.readCond.Broadcast()
		}(wakeDelay)

		s.readCond.Wait()
		if !s.readDeadline.IsZero() && time.Now().After(s.readDeadline) {
			return 0, context.DeadlineExceeded
		}
	}
}

// Write writes data to the stream.
func (s *Stream) Write(b []byte) (int, error) {
	s.mu.Lock()
	if s.writeErr != nil {
		err := s.writeErr
		s.mu.Unlock()
		return 0, err
	}
	if s.closed {
		s.mu.Unlock()
		return 0, io.ErrClosedPipe
	}
	s.mu.Unlock()

	written := 0
	for written < len(b) {
		chunkSize := len(b) - written
		// 用 MTU 上限 - 包头开销，减少分包数
		if chunkSize > int(protocol.MinInitialPacketSize) {
			chunkSize = int(protocol.MinInitialPacketSize)
		}

		s.mu.Lock()
		// Flow control: wait until we can send
		for s.writeOffset+protocol.ByteCount(chunkSize) > s.maxData && !s.closed {
			if s.writeErr != nil {
				err := s.writeErr
				s.mu.Unlock()
				return written, err
			}
			if !s.writeDeadline.IsZero() {
				timer := time.NewTimer(time.Until(s.writeDeadline))
				defer timer.Stop()
				go func() {
					<-timer.C
					s.writeCond.Broadcast()
				}()
			}
			s.writeCond.Wait()
			if !s.writeDeadline.IsZero() && time.Now().After(s.writeDeadline) {
				s.mu.Unlock()
				return written, context.DeadlineExceeded
			}
		}
		if s.closed {
			s.mu.Unlock()
			return written, io.ErrClosedPipe
		}
		s.mu.Unlock()

		chunk := b[written : written+chunkSize]
		s.mu.Lock()
		actualSent := s.conn.sendStreamData(s.streamID, s.writeOffset, chunk, false)
		if actualSent > 0 {
			s.writeOffset += protocol.ByteCount(actualSent)
		}
		s.mu.Unlock()
		written += actualSent
		// 拥塞窗口满时等待，正常发送时也加小间隔防止突发丢包
		if actualSent == 0 {
			time.Sleep(time.Millisecond)
		}
	}

	return written, nil
}

// Close closes the stream for writing.
func (s *Stream) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.finSent {
		return nil
	}
	s.finSent = true
	s.conn.sendStreamData(s.streamID, s.writeOffset, nil, true)
	return nil
}

// CancelRead cancels reading from the stream.
func (s *Stream) CancelRead(code protocol.ErrCode) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reset = true
	s.readBuf = nil
	s.readCond.Broadcast()
}

// CancelWrite cancels writing to the stream.
func (s *Stream) CancelWrite(code protocol.ErrCode) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.writeErr = io.ErrClosedPipe
	s.writeCond.Broadcast()
}

// SetReadDeadline sets the read deadline.
func (s *Stream) SetReadDeadline(t time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.readDeadline = t
	s.readCond.Broadcast()
	return nil
}

// SetWriteDeadline sets the write deadline.
func (s *Stream) SetWriteDeadline(t time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.writeDeadline = t
	s.writeCond.Broadcast()
	return nil
}

// SetDeadline sets both read and write deadlines.
func (s *Stream) SetDeadline(t time.Time) error {
	_ = s.SetReadDeadline(t)
	_ = s.SetWriteDeadline(t)
	return nil
}

// tryFlushPending 检查 pending 中是否有可拼接到 readBuf 的数据
func (s *Stream) tryFlushPending() {
	for {
		progress := false
		for offset, chunk := range s.pending {
			if offset > s.reassemblyOffset {
				continue
			}
			delete(s.pending, offset)
			end := offset + protocol.ByteCount(len(chunk))
			if end > s.reassemblyOffset {
				s.readBuf = append(s.readBuf, chunk[s.reassemblyOffset-offset:]...)
				s.reassemblyOffset = end
				progress = true
			}
		}
		if !progress {
			break
		}
	}
	s.finRead = s.finalSize >= 0 && s.reassemblyOffset == s.finalSize
}

// handleStreamData processes incoming stream data.
func (s *Stream) handleStreamData(offset protocol.ByteCount, data []byte, fin bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.finRead || s.reset {
		return
	}

	end := offset + protocol.ByteCount(len(data))
	if fin {
		s.finalSize = end
	}
	// 丢弃重复/已消费的数据（重传包会携带相同偏移量的数据）
	if end <= s.reassemblyOffset {
		s.tryFlushPending()
		s.readCond.Broadcast()
		return
	}

	if offset <= s.reassemblyOffset {
		s.readBuf = append(s.readBuf, data[s.reassemblyOffset-offset:]...)
		s.reassemblyOffset = end
		s.tryFlushPending()
		s.readCond.Broadcast()
	} else {
		// 乱序到达，暂存到 pending 等待按序拼接
		if len(data) > len(s.pending[offset]) {
			s.pending[offset] = data
		}
	}

	// 参考 quic-go：收到数据即检查流控窗口，而非等 Read() 调用
	available := s.readMaxData - s.reassemblyOffset
	if available < 524288 { // 1MB/2
		s.readMaxData = s.reassemblyOffset + 1048576
		s.conn.sendMaxStreamData(s.streamID, s.readMaxData)
	}
}

// updateMaxData updates the flow control limit.
func (s *Stream) updateMaxData(maxData protocol.ByteCount) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if maxData > s.maxData {
		s.maxData = maxData
		s.writeCond.Broadcast()
	}
}
