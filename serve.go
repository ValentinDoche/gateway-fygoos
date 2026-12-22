package gateway

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"
)

const (
	readHeaderTimeout = 10 * time.Second
	idleTimeout       = 120 * time.Second
	maxTCPConns       = 512
	shutdownGrace     = 5 * time.Second
)

type (
	socketKey  struct{}
	peerUIDKey struct{}
)

// FromSocket reports whether r came in on the Unix socket (the FygoOS
// gateway) rather than on the TCP port. Only requests served by [Serve] can be
// marked; any other request counts as TCP.
func FromSocket(r *http.Request) bool {
	v, _ := r.Context().Value(socketKey{}).(bool)
	return v
}

// PeerUID returns the UID of the process connected to the Unix socket. The
// socket is open to every local user (mode 0666): a handler that trusts the
// X-Trim-* headers, or acts with more rights than its callers, must check it.
// ok is false on the TCP port, outside [Serve], on systems other than Linux,
// or if the kernel gave no answer; uid is then 0, which is not root: always
// check ok.
func PeerUID(r *http.Request) (uid uint32, ok bool) {
	uid, ok = r.Context().Value(peerUIDKey{}).(uint32)
	return uid, ok
}

// newServer has header and idle timeouts but no read or write timeout, so
// SSE, WebSockets and long uploads keep working.
func newServer(h http.Handler, socket bool) *http.Server {
	s := &http.Server{Handler: h, ReadHeaderTimeout: readHeaderTimeout, IdleTimeout: idleTimeout}
	if socket {
		s.ConnContext = func(ctx context.Context, c net.Conn) context.Context {
			ctx = context.WithValue(ctx, socketKey{}, true)
			if uid, ok := peerUID(c); ok {
				ctx = context.WithValue(ctx, peerUIDKey{}, uid)
			}
			return ctx
		}
	}
	return s
}

// Serve serves h on the Unix socket used by the FygoOS gateway and on the TCP
// port from the settings file, re-read every 5 seconds so changes apply
// without a restart. When the TCP address changes or the port is turned off,
// all its connections are closed, WebSockets included. It returns nil on
// SIGTERM or SIGINT, or when ctx is done, and an error if the socket stops
// serving.
func Serve(ctx context.Context, h http.Handler, socket, settings string) error {
	os.Remove(socket)
	ul, err := net.Listen("unix", socket)
	if err != nil {
		return err
	}
	defer os.Remove(socket)
	// 0666: the FygoOS gateway connects as a user the package does not know.
	// Handlers can check who connected with PeerUID.
	if err := os.Chmod(socket, 0666); err != nil {
		ul.Close()
		return fmt.Errorf("chmod %s: %w", socket, err)
	}
	us := newServer(h, true)
	failed := make(chan error, 1)
	go func() { failed <- us.Serve(ul) }()
	defer us.Close()
	log.Printf("listening on %s", socket)

	var tcp *tcpServer
	current, lastErr := "", ""
	sync := func() {
		want := ReadSettings(settings).Addr()
		if want == current {
			return
		}
		if tcp != nil {
			tcp.stop(shutdownGrace)
			log.Printf("closed %s", current)
			tcp, current = nil, ""
		}
		if want == "" {
			return
		}
		t, err := listenTCP(h, want)
		if err != nil {
			if lastErr != want {
				log.Printf("cannot listen on %s: %v (retrying every 5 s)", want, err)
				lastErr = want
			}
			return
		}
		lastErr = ""
		tcp, current = t, want
		log.Printf("listening on %s", want)
	}
	sync()

	ctx, stop := signal.NotifyContext(ctx, syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-tick.C:
			sync()
		case err := <-failed:
			if tcp != nil {
				tcp.stop(0)
			}
			return fmt.Errorf("socket %s: %w", socket, err)
		case <-ctx.Done():
			if tcp != nil {
				tcp.stop(0)
			}
			return nil
		}
	}
}

// tcpServer tracks its connections, hijacked ones (WebSockets) included, so
// stop can close them all. It refuses connections over maxTCPConns.
type tcpServer struct {
	srv    *http.Server
	ln     net.Listener
	mu     sync.Mutex
	conns  map[*trackedConn]struct{}
	closed bool
}

func listenTCP(h http.Handler, addr string) (*tcpServer, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	t := &tcpServer{srv: newServer(h, false), ln: ln, conns: map[*trackedConn]struct{}{}}
	go t.srv.Serve(trackingListener{ln, t})
	return t, nil
}

func (t *tcpServer) addr() string { return t.ln.Addr().String() }

// stop waits up to grace for requests in progress, then closes everything.
func (t *tcpServer) stop(grace time.Duration) {
	if grace > 0 {
		ctx, cancel := context.WithTimeout(context.Background(), grace)
		t.srv.Shutdown(ctx)
		cancel()
	}
	t.srv.Close()
	t.mu.Lock()
	t.closed = true
	conns := make([]*trackedConn, 0, len(t.conns))
	for c := range t.conns {
		conns = append(conns, c)
	}
	t.mu.Unlock()
	for _, c := range conns {
		c.Close()
	}
}

func (t *tcpServer) track(c net.Conn) net.Conn {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed || len(t.conns) >= maxTCPConns {
		return nil
	}
	tc := &trackedConn{Conn: c, t: t}
	t.conns[tc] = struct{}{}
	return tc
}

type trackingListener struct {
	net.Listener
	t *tcpServer
}

func (l trackingListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if tc := l.t.track(c); tc != nil {
			return tc, nil
		}
		c.Close()
	}
}

type trackedConn struct {
	net.Conn
	t    *tcpServer
	once sync.Once
}

func (c *trackedConn) Close() error {
	c.once.Do(func() {
		c.t.mu.Lock()
		delete(c.t.conns, c)
		c.t.mu.Unlock()
	})
	return c.Conn.Close()
}
