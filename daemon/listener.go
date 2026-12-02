package daemon

import (
	"container/list"
	"context"
	"io"
	"net"
	"net/http"
	"sync"
	"time"
)

const (
	// headerTimeout bounds how long a client may take to send a request's
	// headers, measured from the first byte of the request.
	headerTimeout = 5 * time.Second

	// idleTimeout bounds how long a keep-alive connection may sit between
	// requests.
	idleTimeout = 5 * time.Second

	// bodyProgressTimeout is how long a proxied request body may go without
	// delivering bodyProgressBytes. The proxy does not use http.Server's
	// ReadTimeout: that deadline also covers the background read net/http
	// runs while the handler waits on the upstream, and cancels the request
	// when it fires.
	bodyProgressTimeout = 5 * time.Second
	bodyProgressBytes   = 4 << 10

	// responseTimeout bounds how long a proxied response may take to reach
	// the client, measured from its first byte rather than from the request
	// (as http.Server's WriteTimeout would), so slow upstreams still work.
	responseTimeout = 5 * time.Second

	// maxIncompleteConns is how many connections a listener holds that have
	// not yet finished sending request headers. Accepting past it closes the
	// oldest such connection, so stalled clients cannot stop new accepts.
	maxIncompleteConns = 32

	tcpKeepAlive = 3 * time.Minute
)

// connLimitListener caps the connections that are still sending request
// headers. A connection counts from Accept until net/http has parsed its
// headers (StateActive), and is evicted oldest-first once the cap is hit.
type connLimitListener struct {
	net.Listener
	max           int
	limitResponse bool

	mu         sync.Mutex
	incomplete *list.List
	elems      map[net.Conn]*list.Element
}

// listen opens a TCP listener for addr. When limitResponse is set, accepted
// connections are *deadlineConn and enforce responseTimeout.
func listen(addr string, limitResponse bool) (*connLimitListener, error) {
	lc := net.ListenConfig{KeepAlive: tcpKeepAlive}
	ln, err := lc.Listen(context.Background(), "tcp", addr)
	if err != nil {
		return nil, err
	}
	return &connLimitListener{
		Listener:      ln,
		max:           maxIncompleteConns,
		limitResponse: limitResponse,
		incomplete:    list.New(),
		elems:         map[net.Conn]*list.Element{},
	}, nil
}

func (l *connLimitListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	if l.limitResponse {
		c = &deadlineConn{Conn: c}
	}

	var evict net.Conn
	l.mu.Lock()
	l.elems[c] = l.incomplete.PushBack(c)
	if l.incomplete.Len() > l.max {
		evict = l.incomplete.Remove(l.incomplete.Front()).(net.Conn)
		delete(l.elems, evict)
	}
	l.mu.Unlock()

	if evict != nil {
		evict.Close()
	}
	return c, nil
}

// connState must be installed as the server's ConnState hook.
func (l *connLimitListener) connState(c net.Conn, state http.ConnState) {
	switch state {
	case http.StateActive, http.StateHijacked, http.StateClosed:
		l.mu.Lock()
		if e, ok := l.elems[c]; ok {
			l.incomplete.Remove(e)
			delete(l.elems, c)
		}
		l.mu.Unlock()
	}
	if dc, ok := c.(*deadlineConn); ok && state == http.StateHijacked {
		dc.hijack()
	}
}

// deadlineConn starts a responseTimeout write deadline at the first write of
// each response, so a client that stops reading cannot hold the connection.
type deadlineConn struct {
	net.Conn

	mu       sync.Mutex
	armed    bool
	hijacked bool
}

func (c *deadlineConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	if !c.armed && !c.hijacked {
		c.armed = true
		c.Conn.SetWriteDeadline(time.Now().Add(responseTimeout))
	}
	c.mu.Unlock()
	return c.Conn.Write(p)
}

// startResponse clears the write deadline until the next response begins.
func (c *deadlineConn) startResponse() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.hijacked {
		return
	}
	c.armed = false
	c.Conn.SetWriteDeadline(time.Time{})
}

// hijack hands the connection to the handler (protocol upgrades) without
// deadlines, as before.
func (c *deadlineConn) hijack() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.hijacked = true
	c.Conn.SetWriteDeadline(time.Time{})
}

type connContextKey struct{}

func saveConn(ctx context.Context, c net.Conn) context.Context {
	return context.WithValue(ctx, connContextKey{}, c)
}

// limitProxyIO applies responseTimeout to each response and requires a
// request body to deliver bodyProgressBytes every bodyProgressTimeout. Once
// the body is fully read the read deadline is cleared, so waiting on a slow
// upstream does not cancel the request.
func limitProxyIO(next http.Handler) http.Handler {
	return http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		conn, ok := req.Context().Value(connContextKey{}).(*deadlineConn)
		if !ok {
			next.ServeHTTP(rw, req)
			return
		}
		conn.startResponse()
		if req.Body == nil || req.Body == http.NoBody {
			next.ServeHTTP(rw, req)
			return
		}
		body := &progressBody{ReadCloser: req.Body, conn: conn}
		body.extend()
		defer body.finish()
		// net/http inspects the original Request's Body after the handler
		// writes its header to decide whether the connection can be reused,
		// so the wrapper goes on a copy.
		r2 := new(http.Request)
		*r2 = *req
		r2.Body = body
		next.ServeHTTP(rw, r2)
	})
}

type progressBody struct {
	io.ReadCloser
	conn *deadlineConn

	mu sync.Mutex
	// done is set when the handler returns. After that net/http owns the
	// connection's deadlines and may already be reading the next request.
	done    bool
	pending int
}

func (b *progressBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.done {
		return n, err
	}
	if err == io.EOF {
		b.conn.SetReadDeadline(time.Time{})
		// A 100 Continue written before the upload must not start the
		// response clock.
		b.conn.startResponse()
		return n, err
	}
	b.pending += n
	if b.pending >= bodyProgressBytes {
		b.extend()
	}
	return n, err
}

// extend must be called with mu held or before the body is shared.
func (b *progressBody) extend() {
	b.pending = 0
	b.conn.SetReadDeadline(time.Now().Add(bodyProgressTimeout))
}

func (b *progressBody) finish() {
	b.mu.Lock()
	b.done = true
	b.mu.Unlock()
}
