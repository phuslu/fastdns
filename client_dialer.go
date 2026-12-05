package fastdns

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"reflect"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"
)

// UDPDialer is a custom dialer for creating UDP connections.
// It manages a pool of connections to optimize performance in scenarios
// where multiple UDP connections to the same server are required.
type UDPDialer struct {
	// Addr specifies the remote UDP address that the dialer will connect to.
	Addr *net.UDPAddr

	// MaxConns limits the maximum number of UDP connections that can be created
	// and reused. Once this limit is reached, no new connections will be made.
	// If not set, use 64 as default.
	MaxConns uint16

	once    sync.Once
	conns   chan net.Conn
	initErr error
}

// DialContext returns a pooled UDP connection, waiting until one is available
// or the context is done.
func (d *UDPDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	d.once.Do(d.init)
	if d.initErr != nil {
		return nil, d.initErr
	}
	select {
	case conn := <-d.conns:
		return conn, nil
	default:
	}
	select {
	case conn := <-d.conns:
		return conn, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// init fills the connection pool on first use. Any error is stored on the dialer
// so that later calls fail fast instead of blocking on a partially filled pool.
func (d *UDPDialer) init() {
	if d.MaxConns == 0 {
		d.MaxConns = 16
	}
	d.conns = make(chan net.Conn, d.MaxConns)
	for range d.MaxConns {
		conn, err := net.DialUDP("udp", nil, d.Addr)
		if err != nil {
			d.initErr = err
			return
		}
		d.conns <- conn
	}
}

// Put returns the UDP connection to the pool for reuse.
func (d *UDPDialer) Put(conn net.Conn) {
	d.conns <- conn
}

// release returns the UDP socket to the pool. A datagram socket stays usable
// after a timeout, so it is always reused once the caller has cleared its
// deadline, keeping the pool at full capacity even after repeated failures.
func (d *UDPDialer) release(conn net.Conn, err error) {
	d.conns <- conn
}

// TCPDialer is a custom dialer for creating TLS connections.
// It manages a pool of connections to optimize performance in scenarios
// where multiple TLS connections to the same server are required.
type TCPDialer struct {
	// Addr specifies the remote TLS address that the dialer will connect to.
	Addr *net.TCPAddr

	// TLSConfig specifies the *tls.Config for TLS handshakes.
	// If set, use DoT instead of TCP protocol.
	TLSConfig *tls.Config

	// Timeout specifies the maximum duration for a query to complete.
	// If a query exceeds this duration, it will result in a timeout error.
	Timeout time.Duration

	// MaxConns limits the maximum number of TLS connections that can be created
	// and reused. Once this limit is reached, no new connections will be made.
	// If not set, use 8 as default.
	MaxConns uint16

	once  sync.Once
	conns chan net.Conn
}

// DialContext returns a pooled TCP or TLS connection, waiting until one is
// available or the context is done.
func (d *TCPDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	d.once.Do(d.init)
	var conn net.Conn
	select {
	case conn = <-d.conns:
	default:
		select {
		case conn = <-d.conns:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if c, _ := conn.(*tcpConn); c != nil {
		c.ctx = ctx
	}
	return conn, nil
}

// init fills the pool with lazily-connected wrappers on first use.
func (d *TCPDialer) init() {
	if d.MaxConns == 0 {
		d.MaxConns = 8
	}
	d.conns = make(chan net.Conn, d.MaxConns)
	for range d.MaxConns {
		d.conns <- &tcpConn{dialer: d, buffer: make([]byte, 0, 1024)}
	}
}

// Put returns the TCP connection wrapper to the pool.
func (d *TCPDialer) Put(conn net.Conn) {
	if c, _ := conn.(*tcpConn); c != nil {
		c.ctx = nil
	}
	d.conns <- conn
}

// release returns the wrapper to the pool. When the exchange failed the
// underlying stream may be in an undefined state (idle timeout, EOF, protocol
// error), so it is closed and cleared; the next Write transparently reconnects.
func (d *TCPDialer) release(conn net.Conn, err error) {
	if err != nil {
		if c, _ := conn.(*tcpConn); c != nil && c.Conn != nil {
			_ = c.Conn.Close()
			c.Conn = nil
		}
	}
	d.Put(conn)
}

// tcpConn is a pooled wrapper that connects lazily on the first Write. Until
// then there is no underlying stream, so every net.Conn method is defined on
// the wrapper itself instead of being promoted from a nil Conn: deadlines are
// kept and applied once connected, and Read, Close and the address methods
// return without touching the stream. Any I/O error closes the stream and the
// next Write reconnects, so a wrapper put back after a failure stays usable.
type tcpConn struct {
	net.Conn
	ctx    context.Context
	dialer *TCPDialer
	buffer []byte
	broken atomic.Bool

	readDeadline  time.Time
	writeDeadline time.Time
}

// Write ensures the underlying TCP or TLS connection is ready and sends the framed payload.
func (c *tcpConn) Write(b []byte) (int, error) {
	if c.Conn == nil || c.broken.Load() {
		if c.Conn != nil {
			_ = c.Conn.Close()
			c.Conn = nil
		}
		c.broken.Store(false)
		// Dial with the query context so cancellation interrupts the lazy connect.
		ctx := c.ctx
		if ctx == nil {
			ctx = context.Background()
		}
		// A write deadline set before connecting bounds the connect as well.
		dialer := &net.Dialer{Timeout: c.dialer.Timeout, Deadline: c.writeDeadline}
		var conn net.Conn
		var err error
		if c.dialer.TLSConfig != nil {
			conn, err = (&tls.Dialer{NetDialer: dialer, Config: c.dialer.TLSConfig}).DialContext(ctx, "tcp", c.dialer.Addr.String())
		} else {
			conn, err = dialer.DialContext(ctx, "tcp", c.dialer.Addr.String())
		}
		if err != nil {
			return 0, err
		}
		if !c.readDeadline.IsZero() {
			_ = conn.SetReadDeadline(c.readDeadline)
		}
		if !c.writeDeadline.IsZero() {
			_ = conn.SetWriteDeadline(c.writeDeadline)
		}
		c.Conn = conn
	}

	n := len(b)
	c.buffer = append(c.buffer[:0], byte(n>>8), byte(n&0xFF))
	c.buffer = append(c.buffer, b...)
	if _, err := c.Conn.Write(c.buffer); err != nil {
		c.fail()
		return 0, err
	}
	return n, nil
}

// Read reads one framed DNS response from the TCP connection into b. The frame
// is read in full even when the stream delivers it in pieces; a frame larger
// than b fails with io.ErrShortBuffer.
func (c *tcpConn) Read(b []byte) (int, error) {
	if c.Conn == nil {
		return 0, net.ErrClosed
	}
	hdr := c.buffer[:2]
	if _, err := io.ReadFull(c.Conn, hdr); err != nil {
		c.fail()
		return 0, err
	}
	m := int(hdr[0])<<8 | int(hdr[1])
	if m > len(b) {
		c.fail()
		return 0, io.ErrShortBuffer
	}
	if _, err := io.ReadFull(c.Conn, b[:m]); err != nil {
		c.fail()
		return 0, err
	}
	return m, nil
}

// fail closes a stream left mid-frame or timed out, so it is never reused.
func (c *tcpConn) fail() {
	_ = c.Conn.Close()
	c.broken.Store(true)
}

// Close closes the underlying stream, if any; the next Write reconnects.
func (c *tcpConn) Close() error {
	if c.Conn == nil {
		return nil
	}
	c.broken.Store(true)
	return c.Conn.Close()
}

// LocalAddr returns the local address, or an empty one before connecting.
func (c *tcpConn) LocalAddr() net.Addr {
	if c.Conn == nil {
		return &net.TCPAddr{}
	}
	return c.Conn.LocalAddr()
}

// RemoteAddr returns the remote address, or the dialer's before connecting.
func (c *tcpConn) RemoteAddr() net.Addr {
	if c.Conn == nil {
		return c.dialer.Addr
	}
	return c.Conn.RemoteAddr()
}

// SetDeadline sets both deadlines, applying them once connected.
func (c *tcpConn) SetDeadline(t time.Time) error {
	c.readDeadline, c.writeDeadline = t, t
	if c.Conn == nil {
		return nil
	}
	return c.Conn.SetDeadline(t)
}

// SetReadDeadline sets the read deadline, applying it once connected.
func (c *tcpConn) SetReadDeadline(t time.Time) error {
	c.readDeadline = t
	if c.Conn == nil {
		return nil
	}
	return c.Conn.SetReadDeadline(t)
}

// SetWriteDeadline sets the write deadline, applying it once connected.
func (c *tcpConn) SetWriteDeadline(t time.Time) error {
	c.writeDeadline = t
	if c.Conn == nil {
		return nil
	}
	return c.Conn.SetWriteDeadline(t)
}

// HTTPDialer is a custom dialer for creating HTTP connections.
// It allows sending HTTP requests with a specified endpoint, user agent, and transport configuration.
type HTTPDialer struct {
	// Endpoint specifies the HTTP server's URL that the dialer will connect to.
	// This is the base address used for sending HTTP requests.
	Endpoint *url.URL

	// Transport allows for customizing the underlying transport mechanism used
	// for making HTTP requests. If set, it overrides the default RoundTripper behavior.
	Transport http.RoundTripper

	// Header defines the request header that will be sent in the HTTP requests.
	// It can be customized for specific needs, E.g. User-Agent.
	Header http.Header

	once sync.Once
	pool sync.Pool
}

// DialContext returns an HTTP connection wrapper for DNS-over-HTTPS queries.
func (d *HTTPDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	d.once.Do(func() {
		if d.Header == nil {
			d.Header = http.Header{
				"content-type": []string{"application/dns-message"},
				"user-agent":   []string{"fastdns/1.0"},
			}
		}
		d.pool = sync.Pool{
			New: func() any {
				return &httpConn{
					req: &http.Request{
						Method: http.MethodPost,
						URL:    d.Endpoint,
						Host:   d.Endpoint.Host,
						Header: d.Header,
					},
					reader: new(bufferreader),
					writer: new(bufferwriter),
				}
			},
		}
	})

	c := d.pool.Get().(*httpConn)
	c.dialer = d
	c.ctx = ctx
	c.deadline = time.Time{}
	c.writer.B = c.writer.B[:0]
	c.reader.B = nil
	c.resp = nil
	return c, nil
}

// Put releases the HTTP connection wrapper back to the pool.
func (d *HTTPDialer) Put(conn net.Conn) {
	if c, _ := conn.(*httpConn); c != nil {
		d.pool.Put(c)
	}
}

// release returns the wrapper to the pool. Its buffers are reset on the next
// DialContext, so it is safe to reuse even after a failed exchange.
func (d *HTTPDialer) release(conn net.Conn, err error) {
	d.Put(conn)
}

type httpConn struct {
	dialer   *HTTPDialer
	ctx      context.Context
	deadline time.Time
	req      *http.Request
	reader   *bufferreader
	writer   *bufferwriter
	resp     []byte
}

// Read copies buffered HTTP response bytes into b.
func (c *httpConn) Read(b []byte) (n int, err error) {
	if c.resp == nil {
		err = io.EOF
		return
	}

	n = copy(b, c.resp)
	if n < len(c.resp) {
		c.resp = c.resp[n:]
	} else {
		c.resp = nil
	}

	return n, nil
}

// Write issues the DNS-over-HTTPS request and stores the response body for reads.
func (c *httpConn) Write(b []byte) (n int, err error) {
	var tr = c.dialer.Transport
	if tr == nil {
		tr = http.DefaultTransport
	}

	c.reader.B = b
	c.req.Body = c.reader
	c.req.ContentLength = int64(len(b))

	// Bound the round trip by the query deadline, since net/http only honors
	// the request context.
	ctx := c.ctx
	if !c.deadline.IsZero() {
		if t, ok := ctx.Deadline(); !ok || c.deadline.Before(t) {
			var cancel context.CancelFunc
			ctx, cancel = context.WithDeadline(ctx, c.deadline)
			defer cancel()
		}
	}

	// c.req.ctx = ctx
	*(*context.Context)(unsafe.Pointer(uintptr(unsafe.Pointer(c.req)) + httpctxoffset)) = ctx

	resp, err := tr.RoundTrip(c.req)
	if err != nil {
		return 0, fmt.Errorf("fastdns: roundtrip %s error: %w", c.dialer.Endpoint, err)
	}
	defer resp.Body.Close() // nolint:errcheck

	_, err = io.Copy(c.writer, resp.Body)
	if err != nil {
		return 0, fmt.Errorf("fastdns: read from %s error: %w", c.dialer.Endpoint, err)
	}
	if resp.StatusCode != http.StatusOK || resp.ContentLength <= 0 {
		return 0, fmt.Errorf("fastdns: read from %s error: %s: %s", c.dialer.Endpoint, resp.Status, c.writer.B)
	}

	c.resp = c.writer.B
	return len(b), nil
}

// Close is a no-op to satisfy the net.Conn interface.
func (c *httpConn) Close() (err error) {
	return
}

// LocalAddr returns a placeholder local address for compatibility.
func (c *httpConn) LocalAddr() net.Addr {
	return &net.TCPAddr{}
}

// RemoteAddr returns a placeholder remote address for compatibility.
func (c *httpConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{}
}

// SetDeadline is a stub to satisfy the net.Conn interface.
func (c *httpConn) SetDeadline(t time.Time) error {
	return errors.ErrUnsupported
}

// SetReadDeadline is a stub to satisfy the net.Conn interface.
func (c *httpConn) SetReadDeadline(t time.Time) error {
	return errors.ErrUnsupported
}

// SetWriteDeadline is a stub to satisfy the net.Conn interface.
func (c *httpConn) SetWriteDeadline(t time.Time) error {
	return errors.ErrUnsupported
}

var httpctxoffset = func() uintptr {
	var req http.Request
	v := reflect.TypeOf(req)
	for i := 0; i < v.NumField(); i++ {
		field := v.Field(i)
		if field.Name == "ctx" {
			return field.Offset
		}
	}
	panic("unsupported go version, please upgrade fastdns")
}()

type bufferwriter struct {
	B []byte
}

// Write appends p to the buffered writer backing store.
func (b *bufferwriter) Write(p []byte) (int, error) {
	b.B = append(b.B, p...)
	return len(p), nil
}

// ReadFrom reads all data from r into the buffer.
func (b *bufferwriter) ReadFrom(r io.Reader) (int64, error) {
	var total int64
	for {
		if cap(b.B)-len(b.B) < 512 {
			newCap := cap(b.B) + 4096
			grown := make([]byte, len(b.B), newCap)
			copy(grown, b.B)
			b.B = grown
		}
		n, err := r.Read(b.B[len(b.B):cap(b.B)])
		b.B = b.B[:len(b.B)+n]
		total += int64(n)
		if err != nil {
			if err == io.EOF {
				return total, nil
			}
			return total, err
		}
	}
}

type bufferreader struct {
	B []byte
}

// Read copies buffered data into b or reports EOF when exhausted.
func (r *bufferreader) Read(b []byte) (int, error) {
	if r.B == nil {
		return 0, io.EOF
	}

	n := copy(b, r.B)
	if n < len(r.B) {
		r.B = r.B[n:]
	} else {
		r.B = nil
	}

	return n, nil
}

// Close releases the buffered reader resources.
func (r *bufferreader) Close() error {
	r.B = nil
	return nil
}

// WriteTo writes the buffered data to w.
func (r *bufferreader) WriteTo(w io.Writer) (int64, error) {
	n, err := w.Write(r.B)
	return int64(n), err
}

var _ io.Writer = (*bufferwriter)(nil)
var _ io.ReaderFrom = (*bufferwriter)(nil)
var _ io.ReadCloser = (*bufferreader)(nil)
var _ io.WriterTo = (*bufferreader)(nil)
