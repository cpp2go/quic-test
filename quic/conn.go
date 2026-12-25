package quic

import (
	"context"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"quic-test/quic/protocol"
	"quic-test/quic/quicvarint"
	"quic-test/quic/utils"
	"quic-test/quic/wire"
)

// Buffer pools for receive and send packet copies.
var (
	recvBufPool = sync.Pool{
		New: func() any {
			return make([]byte, 65536)
		},
	}
	sentPacketPool = sync.Pool{
		New: func() any {
			return &sentPacket{}
		},
	}
)

// poolGetRecvBuf returns a buffer from the receive pool, guaranteed to have at least n capacity.
func poolGetRecvBuf(n int) []byte {
	b := recvBufPool.Get().([]byte)
	if cap(b) < n {
		return make([]byte, n)
	}
	return b[:n]
}

// poolPutRecvBuf returns a receive buffer to the pool.
func poolPutRecvBuf(b []byte) {
	recvBufPool.Put(b[:cap(b)])
}

// ConnectionState holds information about the QUIC connection.
type ConnectionState struct {
	Version           protocol.Version
	SupportsDatagrams bool
}

// Connection represents a single QUIC connection.
type Connection struct {
	perspective protocol.Perspective
	version     protocol.Version

	// Connection IDs
	destConnID protocol.ConnectionID // destination connection ID (remote)
	srcConnID  protocol.ConnectionID // source connection ID (local)

	// UDP connection
	conn       net.PacketConn
	remoteAddr net.Addr

	// Stream management
	streams   map[protocol.StreamID]*Stream
	streamsMu sync.Mutex
	nextBidi  int64 // next outgoing bidirectional stream number
	nextUni   int64 // next outgoing unidirectional stream number

	// Accept channel for incoming streams
	acceptCh chan *Stream

	// Packet handling
	packetCh  chan []byte
	readyCh   chan struct{} // closed when first packet is received (client uses this to wait for server)
	done      chan struct{}
	closeOnce sync.Once
	closeErr  error
	closeMu   sync.Mutex

	// Packet number management
	sendPN        atomic.Int64
	recvPN        protocol.PacketNumber
	largestRecvPN protocol.PacketNumber

	// Send queue
	sendMu        sync.Mutex
	sendBuf       []byte
	pendingFrames []wire.Frame // 待打包的 ACK/MAX_STREAM_DATA 等控制帧

	// Flow control
	maxStreamsBidi int64
	maxStreamsUni  int64
	connMaxData    protocol.ByteCount
	connReadData   protocol.ByteCount

	// ACK handling
	recvPacketHistory        []protocol.PacketNumber
	sendPacketHistory        []*sentPacket                         // ordered by PN, for loss detection
	sendPacketMap            map[protocol.PacketNumber]*sentPacket // O(1) lookup
	historyMu                sync.Mutex                            // protects sendPacketHistory + sendPacketMap
	ackTimer                 *time.Timer
	immediateAckCh           chan struct{}
	ackElicitingSinceLastAck int
	lastAckTime              time.Time

	// RTT estimation & congestion control
	rttStats   *utils.RTTStats
	congestion utils.Controller

	// Retransmit queue
	retransmitQueue []sentPacket

	// PTO state
	lastRecvAckTime time.Time // last time we received an ACK from peer
	ptoCount        int       // number of consecutive PTOs without receiving an ACK

	// Loss detection
	largestSentPN  protocol.PacketNumber
	largestAckedPN protocol.PacketNumber

	// Remote max stream data tracking
	remoteMaxStreamData map[protocol.StreamID]protocol.ByteCount

	// Local stream data limits
	localMaxStreamData map[protocol.StreamID]protocol.ByteCount

	// Connection state
	connected atomic.Bool
	closed    atomic.Bool

	// Current max packet size (starts at InitialPacketSize, may increase via MTU discovery)
	maxPacketSize protocol.ByteCount

	logf func(format string, args ...interface{})
}

type sentPacket struct {
	pn             protocol.PacketNumber
	buf            [protocol.MaxPacketBufferSize]byte
	dataLen        int
	time           time.Time
	isAckEliciting bool
	acked          bool // 已被对端 ACK
	lost           bool // 已检测为丢包（加入重传队列）
	retransmitted  bool // 已加入重传队列（防止重复入队）
	isRetransmit   bool // 由重传创建的新包（PTO 跳过以免无限循环）
}

func newServerConnection(conn net.PacketConn, remoteAddr net.Addr, destConnID, srcConnID protocol.ConnectionID, version protocol.Version, cfg *Config) *Connection {
	c := &Connection{
		perspective:         protocol.PerspectiveServer,
		version:             version,
		destConnID:          destConnID,
		srcConnID:           srcConnID,
		conn:                conn,
		remoteAddr:          remoteAddr,
		streams:             make(map[protocol.StreamID]*Stream),
		acceptCh:            make(chan *Stream, 100),
		packetCh:            make(chan []byte, 1000),
		readyCh:             make(chan struct{}),
		done:                make(chan struct{}),
		sendBuf:             make([]byte, 0, protocol.MaxPacketBufferSize),
		maxStreamsBidi:      100,
		maxStreamsUni:       100,
		connMaxData:         1048576, // 1MB initial
		recvPacketHistory:   make([]protocol.PacketNumber, 0),
		sendPacketHistory:   make([]*sentPacket, 0),
		sendPacketMap:       make(map[protocol.PacketNumber]*sentPacket),
		immediateAckCh:      make(chan struct{}, 100),
		rttStats:            utils.NewRTTStats(),
		congestion:          newController(cfg),
		retransmitQueue:     make([]sentPacket, 0),
		remoteMaxStreamData: make(map[protocol.StreamID]protocol.ByteCount),
		localMaxStreamData:  make(map[protocol.StreamID]protocol.ByteCount),
		maxPacketSize:       protocol.InitialPacketSize,
		logf: func(format string, args ...interface{}) {
			fmt.Printf("[server] "+format+"\n", args...)
		},
	}
	c.connected.Store(true)
	c.congestion.OnPacketSent(0) // initialize
	// Pass RTT stats to congestion controller
	c.initCongestionRTT()
	go c.run()
	return c
}

func (c *Connection) initCongestionRTT() {
	switch cc := c.congestion.(type) {
	case *utils.BBR:
		cc.SetRTTStats(c.rttStats)
	case *utils.Cubic:
		cc.SetRTT(c.rttStats.SmoothedRTT())
	}
}

func newClientConnection(conn net.PacketConn, remoteAddr net.Addr, destConnID, srcConnID protocol.ConnectionID, version protocol.Version, cfg *Config) *Connection {
	c := &Connection{
		perspective:         protocol.PerspectiveClient,
		version:             version,
		destConnID:          destConnID,
		srcConnID:           srcConnID,
		conn:                conn,
		remoteAddr:          remoteAddr,
		streams:             make(map[protocol.StreamID]*Stream),
		acceptCh:            make(chan *Stream, 100),
		packetCh:            make(chan []byte, 1000),
		readyCh:             make(chan struct{}),
		done:                make(chan struct{}),
		sendBuf:             make([]byte, 0, protocol.MaxPacketBufferSize),
		maxStreamsBidi:      100,
		maxStreamsUni:       100,
		connMaxData:         1048576,
		recvPacketHistory:   make([]protocol.PacketNumber, 0),
		sendPacketHistory:   make([]*sentPacket, 0),
		sendPacketMap:       make(map[protocol.PacketNumber]*sentPacket),
		immediateAckCh:      make(chan struct{}, 100),
		rttStats:            utils.NewRTTStats(),
		congestion:          newController(cfg),
		retransmitQueue:     make([]sentPacket, 0),
		remoteMaxStreamData: make(map[protocol.StreamID]protocol.ByteCount),
		localMaxStreamData:  make(map[protocol.StreamID]protocol.ByteCount),
		maxPacketSize:       protocol.InitialPacketSize,
		logf: func(format string, args ...interface{}) {
			fmt.Printf("[client] "+format+"\n", args...)
		},
	}
	c.connected.Store(true)
	c.congestion.OnPacketSent(0) // initialize
	c.initCongestionRTT()
	go c.run()
	go c.startReadLoop()
	return c
}

// startReadLoop reads UDP packets and feeds them to the connection's packet handler.
// This is used for client connections that own their own UDP socket.
func (c *Connection) startReadLoop() {
	buf := make([]byte, 65536) // 64KB，足够接收任何合法 QUIC 包
	for {
		select {
		case <-c.done:
			return
		default:
		}
		c.conn.SetReadDeadline(time.Now().Add(1 * time.Second))
		n, _, err := c.conn.ReadFrom(buf)
		if err != nil {
			if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
				continue
			}
			select {
			case <-c.done:
				return
			default:
				c.logf("read error: %v (continuing)", err)
				continue // 不退出，重试
			}
		}
		data := poolGetRecvBuf(n)
		copy(data, buf[:n])
		c.handlePacket(data)
	}
}

// updateRemoteAddr updates the remote address (used for connection migration).
func (c *Connection) updateRemoteAddr(newAddr net.Addr) {
	c.sendMu.Lock()
	defer c.sendMu.Unlock()
	c.remoteAddr = newAddr
}

// WaitReady waits for the connection to receive its first packet.
func (c *Connection) WaitReady(ctx context.Context) error {
	select {
	case <-c.readyCh:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-c.done:
		return c.getCloseErr()
	}
}

// LocalAddr returns the local address.
func (c *Connection) LocalAddr() net.Addr {
	return c.conn.LocalAddr()
}

// RemoteAddr returns the remote address.
func (c *Connection) RemoteAddr() net.Addr {
	return c.remoteAddr
}

// AcceptStream blocks until a new stream is accepted from the peer.
func (c *Connection) AcceptStream(ctx context.Context) (*Stream, error) {
	select {
	case s := <-c.acceptCh:
		return s, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-c.done:
		return nil, c.getCloseErr()
	}
}

// OpenStream opens a new bidirectional stream.
func (c *Connection) OpenStream() (*Stream, error) {
	return c.openStream(protocol.StreamTypeBidi)
}

// OpenStreamSync opens a new bidirectional stream, blocking if needed.
func (c *Connection) OpenStreamSync(ctx context.Context) (*Stream, error) {
	return c.openStream(protocol.StreamTypeBidi)
}

func (c *Connection) openStream(stype protocol.StreamType) (*Stream, error) {
	if c.closed.Load() {
		return nil, io.ErrClosedPipe
	}

	c.streamsMu.Lock()
	defer c.streamsMu.Unlock()

	var streamNum int64
	if stype == protocol.StreamTypeBidi {
		streamNum = c.nextBidi
		c.nextBidi++
	} else {
		streamNum = c.nextUni
		c.nextUni++
	}

	streamID := protocol.StreamIDFromParts(streamNum, stype, c.perspective)
	s := newStream(streamID, c)
	c.streams[streamID] = s

	c.logf("opened stream %d", streamID)
	return s, nil
}

// CloseWithError closes the connection with an error.
func (c *Connection) CloseWithError(code protocol.ErrCode, reason string) error {
	c.closeOnce.Do(func() {
		c.closeMu.Lock()
		c.closeErr = fmt.Errorf("%s (code %d)", reason, code)
		c.closeMu.Unlock()

		// Send CONNECTION_CLOSE frame
		frame := &wire.ConnectionCloseFrame{
			IsApplication: true,
			ErrorCode:     code,
			ReasonPhrase:  reason,
		}
		c.sendFrame(frame)
		c.closed.Store(true)

		// Close all streams
		c.streamsMu.Lock()
		for _, s := range c.streams {
			s.mu.Lock()
			s.closed = true
			s.readCond.Broadcast()
			s.writeCond.Broadcast()
			s.mu.Unlock()
		}
		c.streamsMu.Unlock()

		close(c.done)
	})
	return nil
}

// Context returns a context that is cancelled when the connection is closed.
func (c *Connection) Context() context.Context {
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		<-c.done
		cancel()
	}()
	return ctx
}

func (c *Connection) getCloseErr() error {
	c.closeMu.Lock()
	defer c.closeMu.Unlock()
	return c.closeErr
}

// run is the main event loop for the connection.
func (c *Connection) run() {
	ackTicker := time.NewTicker(25 * time.Millisecond)
	defer ackTicker.Stop()
	ptoTicker := time.NewTicker(100 * time.Millisecond)
	defer ptoTicker.Stop()

	for {
		select {
		case data := <-c.packetCh:
			c.handleReceivedPacket(data)
			poolPutRecvBuf(data)
		case <-c.immediateAckCh:
			c.sendAckIfNeeded()
		case <-ackTicker.C:
			c.sendAckIfNeeded()
		case <-ptoTicker.C:
			c.checkPTO()
		case <-c.done:
			return
		}
	}
}

// handlePacket is called by the transport to deliver a packet.
func (c *Connection) handlePacket(data []byte) {
	select {
	case c.packetCh <- data:
	default:
		c.logf("packet channel full, dropping packet (%d bytes)", len(data))
		poolPutRecvBuf(data)
	}
}

func (c *Connection) handleReceivedPacket(data []byte) {
	// Signal that we received the first packet (for client synchronization)
	select {
	case <-c.readyCh:
		// already signaled
	default:
		close(c.readyCh)
	}

	// Parse the packet
	hdr, payload, err := wire.ParsePacket(data)
	if err != nil {
		c.logf("error parsing packet: %v", err)
		return
	}

	if hdr != nil {
		// Long header packet
		c.handleLongHeaderPacket(hdr, payload)
	} else {
		// Short header packet - payload is the raw data
		consumed, pn, pnLen, err := wire.ParseShortHeader(payload, c.destConnID.Len())
		if err != nil {
			c.logf("error parsing short header: %v", err)
			return
		}
		// Decode packet number
		decodedPN := protocol.DecodePacketNumber(pnLen, c.largestRecvPN, pn)
		if decodedPN > c.largestRecvPN {
			c.largestRecvPN = decodedPN
		}
		c.recvPN = decodedPN

		// Record for ACK
		c.recordReceivedPacket(decodedPN)

		// Parse frames from payload
		frameData := payload[consumed:]
		c.parseAndHandleFrames(frameData)
	}
}

func (c *Connection) handleLongHeaderPacket(hdr *wire.Header, payload []byte) {
	// For our simplified QUIC without encryption, we process long header packets directly
	eh, err := hdr.ParseExtended(payload)
	if err != nil || eh == nil {
		return
	}

	decodedPN := protocol.DecodePacketNumber(eh.PacketNumberLen, c.largestRecvPN, eh.PacketNumber)
	if decodedPN > c.largestRecvPN {
		c.largestRecvPN = decodedPN
	}
	c.recvPN = decodedPN

	// Record for ACK
	c.recordReceivedPacket(decodedPN)

	// Parse frames from payload (after packet number)
	frameStart := int(eh.ParsedLen() - hdr.ParsedLen())
	if frameStart < len(payload) {
		frameData := payload[frameStart:]
		c.parseAndHandleFrames(frameData)
	}
}

func (c *Connection) parseAndHandleFrames(data []byte) {
	parser := &wire.FrameParser{}
	offset := 0

	for offset < len(data) {
		frame, consumed, err := parser.ParseNext(data[offset:])
		if err != nil {
			// Unknown/corrupt frame: skip rest of packet, peer will retransmit
			break
		}
		offset += consumed
		c.handleFrame(frame)
	}
}

func (c *Connection) handleFrame(f wire.Frame) {
	switch ff := f.(type) {
	case *wire.StreamFrame:
		c.handleStreamFrame(ff)
	case *wire.AckFrame:
		c.handleAckFrame(ff)
	case *wire.PingFrame:
		// PING received - no response needed for our simplified QUIC
	case *wire.MaxDataFrame:
		c.handleMaxDataFrame(ff)
	case *wire.MaxStreamDataFrame:
		c.handleMaxStreamDataFrame(ff)
	case *wire.MaxStreamsFrame:
		c.handleMaxStreamsFrame(ff)
	case *wire.ConnectionCloseFrame:
		c.handleConnectionCloseFrame(ff)
	case *wire.ResetStreamFrame:
		c.handleResetStreamFrame(ff)
	case *wire.StopSendingFrame:
		c.handleStopSendingFrame(ff)
	case *wire.CryptoFrame:
		// Ignore crypto frames (no encryption)
	case *wire.DataBlockedFrame, *wire.StreamDataBlockedFrame, *wire.StreamsBlockedFrame:
		// These are informational, we can ignore them
	case *wire.PaddingFrame:
		// Padding is ignored
	case *wire.PathChallengeFrame:
		// Respond with PATH_RESPONSE to validate new path
		c.logf("received PATH_CHALLENGE, responding with PATH_RESPONSE")
		c.sendFrame(&wire.PathResponseFrame{Data: ff.Data})
	case *wire.PathResponseFrame:
		// New path validated, nothing else to do
		c.logf("received PATH_RESPONSE, new path validated")
	default:
		c.logf("unhandled frame type: %T", f)
	}
}

func (c *Connection) handleStreamFrame(f *wire.StreamFrame) {
	c.streamsMu.Lock()
	s, exists := c.streams[f.StreamID]
	if !exists {
		// New incoming stream
		s = newStream(f.StreamID, c)
		c.streams[f.StreamID] = s
		c.streamsMu.Unlock()

		// Set initial flow control for this stream
		c.localMaxStreamData[f.StreamID] = 1048576
		c.sendMaxStreamData(f.StreamID, 1048576)

		// Try to accept
		select {
		case c.acceptCh <- s:
		default:
			c.logf("accept channel full, dropping stream %d", f.StreamID)
		}
	} else {
		c.streamsMu.Unlock()
	}

	s.handleStreamData(f.Offset, f.Data, f.Fin)
}

func (c *Connection) handleAckFrame(f *wire.AckFrame) {
	if len(f.AckRanges) == 0 {
		return
	}
	largestAcked := f.AckRanges[0].Largest
	now := time.Now()

	c.historyMu.Lock()
	c.lastRecvAckTime = now
	c.ptoCount = 0 // reset PTO counter on ACK

	// Track largest ACKed PN
	if largestAcked > c.largestAckedPN {
		c.largestAckedPN = largestAcked
	}

	// Update RTT using O(1) map lookup
	if sp, ok := c.sendPacketMap[largestAcked]; ok && !sp.time.IsZero() {
		c.rttStats.UpdateRTT(sp.time, f.DelayTime, now)
	}

	// Visit tracked packets only, so peer-controlled ranges cannot cause unbounded loops.
	for pn, sp := range c.sendPacketMap {
		if sp.acked {
			continue
		}
		for _, ar := range f.AckRanges {
			if pn < ar.Smallest || pn > ar.Largest {
				continue
			}
			packetSize := int64(sp.dataLen)
			c.congestion.OnPacketAcked(packetSize, int64(sp.pn), now)
			sp.acked = true
			break
		}
	}

	// Loss detection: 所有超时包都检测丢包，不因 PN > largestAcked 跳过
	lossDelay := c.rttStats.LossDelay()
	for _, sp := range c.sendPacketHistory {
		if sp.acked || sp.retransmitted {
			continue
		}
		if sp.isAckEliciting && time.Since(sp.time) > lossDelay {
			c.logf("快速重传: pn=%d 超时=%v 已过=%v",
				sp.pn, lossDelay, time.Since(sp.time))
			packetSize := int64(sp.dataLen)
			sp.retransmitted = true
			c.retransmitQueue = append(c.retransmitQueue, *sp)
			c.congestion.OnPacketLost(int64(sp.pn))
			// OnPacketDiscarded 只首次丢包时调用一次
			if !sp.lost {
				sp.lost = true
				c.congestion.OnPacketDiscarded(packetSize)
			}
		}
	}

	// Compact history: remove all acked entries (quic-go style — compact on every ACK)
	c.compactSentHistory()

	c.historyMu.Unlock()

	// Try to retransmit lost packets (must not hold historyMu to avoid deadlock with sendMu)
	c.flushRetransmitQueue()
}

// flushRetransmitQueue retransmits lost packets with NEW packet numbers (quic-go style).
// Using new PNs allows the congestion controller to exit recovery naturally.
func (c *Connection) flushRetransmitQueue() {
	if len(c.retransmitQueue) == 0 {
		return
	}

	c.sendMu.Lock()
	defer c.sendMu.Unlock()

	var remaining []sentPacket
	for _, sp := range c.retransmitQueue {
		packetSize := int64(sp.dataLen)
		if !c.congestion.CanSend(packetSize) {
			c.logf("重传拥塞告警: cwnd=%d inFlight=%d, 仍重传 pn=%d",
				c.congestion.Cwnd(), c.congestion.BytesInFlight(), sp.pn)
		}

		// Skip long header packets: setup frames (PING/MAX_DATA) don't need retransmission
		if sp.dataLen > 0 && sp.buf[0]&0x80 != 0 {
			c.logf("跳过 long header 包 pn=%d, 标记已确认", sp.pn)
			c.historyMu.Lock()
			if orig, ok := c.sendPacketMap[sp.pn]; ok {
				orig.acked = true
			}
			c.historyMu.Unlock()
			continue
		}

		// Get new PN for retransmission (quic-go: retransmitted data gets new PN)
		nextPN := protocol.PacketNumber(c.sendPN.Add(1) - 1)
		if nextPN > c.largestSentPN {
			c.largestSentPN = nextPN
		}
		newPNLen := protocol.PacketNumberLengthForHeader(nextPN, 0)
		oldPNLen := protocol.PacketNumberLengthForHeader(sp.pn, 0)

		// Extract frame payload from old buffer (skip old short header)
		oldHdrLen := 1 + c.destConnID.Len() + int(oldPNLen)
		var framePayload []byte
		if oldHdrLen < sp.dataLen {
			framePayload = sp.buf[oldHdrLen:sp.dataLen]
		}

		// Rebuild packet with new PN
		c.sendBuf = c.sendBuf[:0]
		c.sendBuf = wire.AppendShortHeader(c.sendBuf, c.destConnID, nextPN, newPNLen)
		c.sendBuf = append(c.sendBuf, framePayload...)

		newPacketSize := int64(len(c.sendBuf))
		_, err := c.conn.WriteTo(c.sendBuf, c.remoteAddr)
		if err != nil {
			c.logf("重传错误 pn=%d: %v", sp.pn, err)
			remaining = append(remaining, sp)
		} else {
			c.logf("重传 pn=%d -> %d 成功", sp.pn, nextPN)
			c.congestion.OnPacketSent(newPacketSize)

			// Record new packet in history with new PN
			newSp := sentPacketPool.Get().(*sentPacket)
			newSp.pn = nextPN
			copy(newSp.buf[:], c.sendBuf)
			newSp.dataLen = len(c.sendBuf)
			newSp.time = time.Now()
			newSp.isAckEliciting = true
			newSp.acked = false
			newSp.lost = false
			newSp.retransmitted = false
			newSp.isRetransmit = true // PTO should skip retransmit-created packets
			c.historyMu.Lock()
			c.sendPacketHistory = append(c.sendPacketHistory, newSp)
			c.sendPacketMap[nextPN] = newSp
			// Mark old entry as acked so compactSentHistory cleans it up
			if orig, ok := c.sendPacketMap[sp.pn]; ok {
				orig.acked = true
			}
			c.historyMu.Unlock()
		}
	}
	c.retransmitQueue = remaining
}

func (c *Connection) handleMaxDataFrame(f *wire.MaxDataFrame) {
	// Update connection-level flow control
	c.connMaxData = f.MaximumData
}

func (c *Connection) handleMaxStreamDataFrame(f *wire.MaxStreamDataFrame) {
	c.streamsMu.Lock()
	s, exists := c.streams[f.StreamID]
	if exists {
		s.updateMaxData(f.MaximumStreamData)
	}
	c.streamsMu.Unlock()
}

func (c *Connection) handleMaxStreamsFrame(f *wire.MaxStreamsFrame) {
	if f.Type == protocol.StreamTypeBidi {
		c.maxStreamsBidi = f.MaxStreams
	} else {
		c.maxStreamsUni = f.MaxStreams
	}
}

func (c *Connection) handleConnectionCloseFrame(f *wire.ConnectionCloseFrame) {
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		c.closeMu.Lock()
		c.closeErr = fmt.Errorf("remote closed: %s (code %d)", f.ReasonPhrase, f.ErrorCode)
		c.closeMu.Unlock()

		c.streamsMu.Lock()
		for _, s := range c.streams {
			s.mu.Lock()
			s.closed = true
			s.readCond.Broadcast()
			s.writeCond.Broadcast()
			s.mu.Unlock()
		}
		c.streamsMu.Unlock()

		close(c.done)
	})
}

func (c *Connection) handleResetStreamFrame(f *wire.ResetStreamFrame) {
	c.streamsMu.Lock()
	s, exists := c.streams[f.StreamID]
	c.streamsMu.Unlock()
	if exists {
		s.mu.Lock()
		s.reset = true
		s.finalSize = f.FinalSize
		s.readCond.Broadcast()
		s.mu.Unlock()
	}
}

func (c *Connection) handleStopSendingFrame(f *wire.StopSendingFrame) {
	c.streamsMu.Lock()
	s, exists := c.streams[f.StreamID]
	c.streamsMu.Unlock()
	if exists {
		s.CancelWrite(f.ErrorCode)
	}
}

// sendStreamData sends data on a stream.
// sendStreamData sends stream data and returns the actual number of bytes sent
// (may be less than len(data) due to packet size truncation or congestion).
func (c *Connection) sendStreamData(streamID protocol.StreamID, offset protocol.ByteCount, data []byte, fin bool) int {
	frame := &wire.StreamFrame{
		StreamID:       streamID,
		Offset:         offset,
		Data:           data,
		Fin:            fin,
		DataLenPresent: true,
	}
	if !c.sendFrame(frame) {
		// 拥塞窗口满，未发送，data 被置为 nil
		return 0
	}
	// sendFrame 可能截断了 sf.Data，返回实际发送的字节数
	return len(frame.Data)
}

// sendMaxStreamData queues a MAX_STREAM_DATA frame and flushes immediately.
func (c *Connection) sendMaxStreamData(streamID protocol.StreamID, maxData protocol.ByteCount) {
	c.sendMu.Lock()
	c.pendingFrames = append(c.pendingFrames, &wire.MaxStreamDataFrame{
		StreamID:          streamID,
		MaximumStreamData: maxData,
	})
	c.sendMu.Unlock()
	// 立即刷出，不等下一次 STREAM 帧或 ACK 定时器
	c.flushPendingFrames()
}

// sendFrame serializes and sends a frame.
// Returns true if the frame was actually sent, false if it was queued/dropped.
func (c *Connection) sendFrame(frame wire.Frame) bool {
	if c.closed.Load() {
		return false
	}

	c.historyMu.Lock()
	trackedCount := len(c.sendPacketHistory)
	c.historyMu.Unlock()

	// quic-go style: refuse new data when tracked packets exceed limit (RFC 9000 §13.2.3)
	if _, isStream := frame.(*wire.StreamFrame); isStream && trackedCount >= protocol.MaxOutstandingSentPackets {
		return false
	}
	if trackedCount >= protocol.MaxTrackedSentPackets {
		return false
	}

	c.sendMu.Lock()
	defer c.sendMu.Unlock()

	// 计算实际包开销，精确截断流数据以避免超 MTU
	if sf, ok := frame.(*wire.StreamFrame); ok {
		// 短包头: 1(type) + connID + pnLen(最大4)
		shortHdrOverhead := 1 + c.destConnID.Len() + 4
		// 帧开销: 1(type) + streamID(varint) + [offset(varint)] + dataLen(varint)
		frameOverhead := 1
		frameOverhead += int(quicvarint.Len(uint64(sf.StreamID)))
		if sf.Offset > 0 {
			frameOverhead += int(quicvarint.Len(uint64(sf.Offset)))
		}
		frameOverhead += int(quicvarint.Len(uint64(len(sf.Data))))
		maxData := int(c.maxPacketSize) - shortHdrOverhead - frameOverhead
		if maxData < 0 {
			maxData = 0
		}
		if len(sf.Data) > maxData {
			sf.Data = sf.Data[:maxData]
			sf.DataLenPresent = true
		}

		// STREAM 帧遵守拥塞窗口，避免网络过载导致控制帧也一起丢失
		if !c.congestion.CanSend(int64(len(sf.Data))) {
			sf.Data = nil // 标记未发送，调用方会重试
			return false
		}
	}

	// Build packet
	nextPN := protocol.PacketNumber(c.sendPN.Add(1) - 1)
	if protocol.PacketNumber(nextPN) > c.largestSentPN {
		c.largestSentPN = protocol.PacketNumber(nextPN)
	}
	pnLen := protocol.PacketNumberLengthForHeader(nextPN, 0)

	// Use short header for established connections
	c.sendBuf = c.sendBuf[:0]
	c.sendBuf = wire.AppendShortHeader(c.sendBuf, c.destConnID, nextPN, pnLen)

	// Append frame
	var err error
	c.sendBuf, err = frame.Append(c.sendBuf, c.version)
	if err != nil {
		c.logf("error appending frame: %v", err)
		return false
	}

	// 将待打包的控制帧（ACK、MAX_STREAM_DATA）合并到同一个包中，不超过 MTU
	mtuLimit := int(c.maxPacketSize)
	consumedFrames := 0
	for _, pf := range c.pendingFrames {
		prevLen := len(c.sendBuf)
		c.sendBuf, err = pf.Append(c.sendBuf, c.version)
		if err != nil || len(c.sendBuf) > mtuLimit {
			// 超出包大小限制，回退并保留后续帧
			c.sendBuf = c.sendBuf[:prevLen]
			break
		}
		consumedFrames++
	}
	c.pendingFrames = c.pendingFrames[consumedFrames:]

	packetSize := int64(len(c.sendBuf))

	// Record for potential retransmission (limit history to last 10K entries)
	sp := sentPacketPool.Get().(*sentPacket)
	sp.pn = nextPN
	copy(sp.buf[:], c.sendBuf)
	sp.dataLen = len(c.sendBuf)
	sp.time = time.Now()
	sp.isAckEliciting = isAckElicitingFrame(frame)
	sp.acked = false
	sp.lost = false
	sp.retransmitted = false
	sp.isRetransmit = false
	c.historyMu.Lock()
	c.sendPacketHistory = append(c.sendPacketHistory, sp)
	c.sendPacketMap[nextPN] = sp
	c.historyMu.Unlock()

	// Update congestion tracker
	c.congestion.OnPacketSent(packetSize)

	// Send over UDP
	_, err = c.conn.WriteTo(c.sendBuf, c.remoteAddr)
	if err != nil {
		c.logf("error sending packet: %v", err)
	}
	return true
}

// flushPendingFrames sends any queued ACK/MAX_STREAM_DATA frames as a standalone packet.
func (c *Connection) flushPendingFrames() {
	c.sendMu.Lock()
	defer c.sendMu.Unlock()

	if len(c.pendingFrames) == 0 || c.closed.Load() {
		return
	}

	nextPN := protocol.PacketNumber(c.sendPN.Add(1) - 1)
	if protocol.PacketNumber(nextPN) > c.largestSentPN {
		c.largestSentPN = protocol.PacketNumber(nextPN)
	}
	pnLen := protocol.PacketNumberLengthForHeader(nextPN, 0)

	c.sendBuf = c.sendBuf[:0]
	c.sendBuf = wire.AppendShortHeader(c.sendBuf, c.destConnID, nextPN, pnLen)

	mtuLimit := int(c.maxPacketSize)
	for _, pf := range c.pendingFrames {
		prevLen := len(c.sendBuf)
		var err error
		c.sendBuf, err = pf.Append(c.sendBuf, c.version)
		if err != nil || len(c.sendBuf) > mtuLimit {
			c.sendBuf = c.sendBuf[:prevLen]
			break
		}
	}
	c.pendingFrames = c.pendingFrames[:0]

	if len(c.sendBuf) == 0 {
		return
	}

	// 纯控制帧包不计入拥塞控制（ACK/MAX_STREAM_DATA 不会被对端 ACK，
	// 计入 bytesInFlight 后永远不会递减，导致 cwnd 永久膨胀）
	_, err := c.conn.WriteTo(c.sendBuf, c.remoteAddr)
	if err != nil {
		c.logf("error sending pending frames: %v", err)
	}
}

// SetMaxPacketSize updates the maximum packet size (used by MTU discovery).
func (c *Connection) SetMaxPacketSize(size protocol.ByteCount) {
	if size > protocol.MaxPacketBufferSize {
		size = protocol.MaxPacketBufferSize
	}
	if size >= protocol.MinInitialPacketSize {
		c.maxPacketSize = size
	}
}

// checkPTO checks if we haven't received an ACK for too long and resets congestion state.
func (c *Connection) checkPTO() {
	c.historyMu.Lock()
	lastAck := c.lastRecvAckTime
	ptoCount := c.ptoCount
	if len(c.sendPacketHistory) == 0 && ptoCount == 0 {
		c.historyMu.Unlock()
		return
	}
	c.historyMu.Unlock()

	if lastAck.IsZero() {
		return
	}
	pto := c.rttStats.PTO()
	if pto < 200*time.Millisecond {
		pto = 200 * time.Millisecond
	}
	if time.Since(lastAck) < pto {
		return
	}

	// Max PTO retries before giving up (RFC 9000: close after anti-deadlock timeout)
	const maxPTOCount = 5
	if ptoCount >= maxPTOCount {
		c.logf("PTO 重试达上限 (%d次), 关闭连接", ptoCount)
		c.CloseWithError(protocol.ErrCode(1), "no response from peer")
		return
	}

	c.historyMu.Lock()
	c.ptoCount++
	c.logf("PTO 触发 #%d: 超时=%v, 重置拥塞状态, 未确认包=%d", c.ptoCount, time.Since(lastAck), len(c.sendPacketHistory))
	c.congestion.OnPacketNeedsRetransmit()

	// Retransmit all outstanding ORIGINAL packets (skip retransmitted ones to avoid infinite loop)
	for _, sp := range c.sendPacketHistory {
		if sp.acked || sp.retransmitted || sp.isRetransmit {
			continue
		}
		sp.retransmitted = true
		c.retransmitQueue = append(c.retransmitQueue, *sp)
		if !sp.lost {
			sp.lost = true
			c.congestion.OnPacketDiscarded(int64(sp.dataLen))
		}
	}
	c.lastRecvAckTime = time.Now() // reset timer
	c.historyMu.Unlock()

	c.flushRetransmitQueue()
}

// compactSentHistory removes all acked entries from sendPacketHistory and sendPacketMap,
// returning their packet structs to the pool. Called after every ACK (quic-go style).
func (c *Connection) compactSentHistory() {
	if len(c.sendPacketHistory) == 0 {
		return
	}
	n := 0
	for _, sp := range c.sendPacketHistory {
		if sp.acked {
			delete(c.sendPacketMap, sp.pn)
			sentPacketPool.Put(sp)
		} else {
			c.sendPacketHistory[n] = sp
			n++
		}
	}
	c.sendPacketHistory = c.sendPacketHistory[:n]
}

// isAckElicitingFrame returns true if the frame should trigger an ACK from the peer.
func isAckElicitingFrame(frame wire.Frame) bool {
	switch frame.(type) {
	case *wire.PaddingFrame, *wire.AckFrame:
		return false
	default:
		return true
	}
}

// sendInitialPacket sends a long header Initial packet (used during connection setup).
func (c *Connection) sendInitialPacket(frame wire.Frame) {
	c.sendMu.Lock()
	defer c.sendMu.Unlock()

	nextPN := protocol.PacketNumber(c.sendPN.Add(1) - 1)
	pnLen := protocol.PacketNumberLen4

	// Build long header
	hdr := &wire.ExtendedHeader{
		Header: wire.Header{
			Type:             protocol.PacketTypeInitial,
			Version:          c.version,
			SrcConnectionID:  c.srcConnID,
			DestConnectionID: c.destConnID,
		},
		PacketNumberLen: pnLen,
		PacketNumber:    nextPN,
	}

	// Serialize header
	c.sendBuf = c.sendBuf[:0]
	var err error
	c.sendBuf, err = hdr.Append(c.sendBuf, c.version)
	if err != nil {
		c.logf("error appending header: %v", err)
		return
	}

	// Save the length position
	// Header.Append writes placeholder length at a known position
	headerLen := len(c.sendBuf)

	// Append frame
	c.sendBuf, err = frame.Append(c.sendBuf, c.version)
	if err != nil {
		c.logf("error appending frame: %v", err)
		return
	}

	// Update length field (Length = PacketNumber + Payload)
	frameLen := len(c.sendBuf) - headerLen
	payloadLen := int(pnLen) + frameLen
	wire.SetLength(c.sendBuf, protocol.ByteCount(payloadLen))

	// Pad to minimum initial size if needed, but cap at InitialPacketSize
	for len(c.sendBuf) < protocol.MinInitialPacketSize {
		c.sendBuf = append(c.sendBuf, 0x00)
	}
	// Trim to maxPacketSize if it somehow exceeded
	if len(c.sendBuf) > int(c.maxPacketSize) {
		c.sendBuf = c.sendBuf[:c.maxPacketSize]
	}

	// Record
	sp := sentPacketPool.Get().(*sentPacket)
	sp.pn = nextPN
	copy(sp.buf[:], c.sendBuf)
	sp.dataLen = len(c.sendBuf)
	sp.time = time.Now()
	sp.isAckEliciting = false
	sp.acked = false
	sp.lost = false
	sp.retransmitted = false
	sp.isRetransmit = false
	c.historyMu.Lock()
	c.sendPacketHistory = append(c.sendPacketHistory, sp)
	c.sendPacketMap[nextPN] = sp
	c.historyMu.Unlock()

	c.congestion.OnPacketSent(int64(len(c.sendBuf)))

	_, err = c.conn.WriteTo(c.sendBuf, c.remoteAddr)
	if err != nil {
		c.logf("error sending initial packet: %v", err)
	}
}

// SendPing sends a PING frame to keep the connection alive.

func (c *Connection) recordReceivedPacket(pn protocol.PacketNumber) {
	c.recvPacketHistory = append(c.recvPacketHistory, pn)
	// Keep only the last 1000 packet numbers
	if len(c.recvPacketHistory) > 1000 {
		c.recvPacketHistory = c.recvPacketHistory[100:]
	}

	// Signal immediate ACK to enable fast retransmit on peer
	select {
	case c.immediateAckCh <- struct{}{}:
	default:
	}
}

func (c *Connection) sendAckIfNeeded() {
	if len(c.recvPacketHistory) == 0 {
		return
	}

	// Smart ACK strategy (RFC 9000 §13.2):
	// - Send ACK immediately if we have 2+ ack-eliciting packets since last ACK
	// - Send ACK immediately if max_ack_delay (25ms) has passed
	// - Otherwise, let the timer fire later
	c.ackElicitingSinceLastAck++

	now := time.Now()
	maxDelay := time.Duration(protocol.DefaultMaxAckDelay) * time.Millisecond

	if c.ackElicitingSinceLastAck >= 2 || now.Sub(c.lastAckTime) >= maxDelay {
		// Build ACK ranges from history
		ranges := buildAckRanges(c.recvPacketHistory)
		if len(ranges) == 0 {
			return
		}

		frame := &wire.AckFrame{
			AckRanges: ranges,
			DelayTime: now.Sub(c.lastAckTime),
		}
		// 不直接发送，放入 pendingFrames 等待与 STREAM 帧打包
		c.sendMu.Lock()
		c.pendingFrames = append(c.pendingFrames, frame)
		c.sendMu.Unlock()

		// Reset counters but keep history — server needs ACKs to detect loss even
		// when no new packets arrive. Otherwise client stops ACKing → deadlock.
		c.ackElicitingSinceLastAck = 0
		c.lastAckTime = now

		// Trim history to avoid unbounded growth (keep last 2000 entries)
		if len(c.recvPacketHistory) > 2000 {
			c.recvPacketHistory = c.recvPacketHistory[len(c.recvPacketHistory)-1000:]
		}

		// 如果没有 STREAM 帧要发，立即刷新 pending 帧
		c.flushPendingFrames()
	}
}

func buildAckRanges(packets []protocol.PacketNumber) []wire.AckRange {
	if len(packets) == 0 {
		return nil
	}

	// Sort descending
	sorted := make([]protocol.PacketNumber, len(packets))
	copy(sorted, packets)
	sortPacketNumbers(sorted)

	var ranges []wire.AckRange
	currentRange := wire.AckRange{
		Largest:  sorted[0],
		Smallest: sorted[0],
	}

	for i := 1; i < len(sorted); i++ {
		if sorted[i] == currentRange.Smallest-1 {
			currentRange.Smallest = sorted[i]
		} else if sorted[i] < currentRange.Smallest-1 {
			ranges = append(ranges, currentRange)
			currentRange = wire.AckRange{
				Largest:  sorted[i],
				Smallest: sorted[i],
			}
		}
	}
	ranges = append(ranges, currentRange)

	// Limit to max 5 ranges
	if len(ranges) > 5 {
		ranges = ranges[:5]
	}

	return ranges
}

func sortPacketNumbers(pns []protocol.PacketNumber) {
	n := len(pns)
	for i := 0; i < n; i++ {
		for j := i + 1; j < n; j++ {
			if pns[j] > pns[i] {
				pns[i], pns[j] = pns[j], pns[i]
			}
		}
	}
}

// sendConnectionSetup sends the initial connection setup packets.
func (c *Connection) sendConnectionSetup() {
	// Send a PING in an Initial packet to establish the connection
	c.sendInitialPacket(&wire.PingFrame{})
	// Send initial flow control info
	c.sendInitialPacket(&wire.MaxDataFrame{MaximumData: c.connMaxData})
	c.sendInitialPacket(&wire.MaxStreamsFrame{
		Type:       protocol.StreamTypeBidi,
		MaxStreams: c.maxStreamsBidi,
	})
}
