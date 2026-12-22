package gateway

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

func wsHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, buf, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		buf.WriteString("HTTP/1.1 101 Switching Protocols\r\n\r\n")
		buf.Flush()
		io.Copy(io.Discard, c)
		c.Close()
	})
}

func openHijacked(t *testing.T, addr string) net.Conn {
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	io.WriteString(c, "GET / HTTP/1.1\r\nHost: x\r\n\r\n")
	line, err := bufio.NewReader(c).ReadString('\n')
	if err != nil || !strings.Contains(line, "101") {
		t.Fatalf("upgrade: %q %v", line, err)
	}
	return c
}

func closed(c net.Conn, wait time.Duration) bool {
	c.SetReadDeadline(time.Now().Add(wait))
	_, err := c.Read(make([]byte, 1))
	return err == io.EOF || (err != nil && !os.IsTimeout(err))
}

// waitListening returns once addr accepts connections. It fails the test if
// Serve, whose result is sent to done, returns first, or after 30 seconds.
func waitListening(t *testing.T, done <-chan error, network, addr string) {
	t.Helper()
	// Long enough for several 5 s bind retries, if the picked port was taken meanwhile.
	timeout := time.After(30 * time.Second)
	for {
		c, err := net.Dial(network, addr)
		if err == nil {
			c.Close()
			return
		}
		select {
		case serveErr := <-done:
			t.Fatalf("Serve returned before listening on %s %s: %v", network, addr, serveErr)
		case <-timeout:
			t.Fatalf("Serve not listening on %s %s after 30 s: %v", network, addr, err)
		case <-time.After(10 * time.Millisecond):
		}
	}
}

func TestTCPStopClosesHijacked(t *testing.T) {
	ts, err := listenTCP(wsHandler(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if ts.srv.ReadHeaderTimeout != readHeaderTimeout || ts.srv.IdleTimeout != idleTimeout || ts.srv.ReadTimeout != 0 || ts.srv.WriteTimeout != 0 {
		t.Error("wrong timeouts")
	}
	c := openHijacked(t, ts.addr())
	defer c.Close()
	ts.stop(time.Second)
	if !closed(c, 3*time.Second) {
		t.Error("hijacked connection still open after stop")
	}
}

func TestServe(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix socket")
	}
	dir := t.TempDir()
	sock, settings := filepath.Join(dir, "s.sock"), filepath.Join(dir, "settings")
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	os.WriteFile(settings, []byte("port_access=false\nport="+strconv.Itoa(port)+"\n"), 0644)

	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ws" {
			wsHandler().ServeHTTP(w, r)
			return
		}
		if FromSocket(r) {
			io.WriteString(w, "socket")
		} else {
			io.WriteString(w, "tcp")
		}
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, h, sock, settings) }()
	// The port comes last: once it is open, the socket has its final mode.
	waitListening(t, done, "unix", sock)
	waitListening(t, done, "tcp", "127.0.0.1:"+strconv.Itoa(port))

	uc := http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return net.Dial("unix", sock)
	}}}
	for client, want := range map[*http.Client]string{&uc: "socket", http.DefaultClient: "tcp"} {
		resp, err := client.Get("http://127.0.0.1:" + strconv.Itoa(port) + "/")
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if string(b) != want {
			t.Errorf("got %q, want %q", b, want)
		}
	}
	if fi, err := os.Stat(sock); err != nil || fi.Mode().Perm() != 0666 {
		t.Errorf("socket mode: %v %v", fi, err)
	}

	c, err := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(port))
	if err != nil {
		t.Fatal(err)
	}
	io.WriteString(c, "GET /ws HTTP/1.1\r\nHost: x\r\n\r\n")
	bufio.NewReader(c).ReadString('\n')
	os.WriteFile(settings, nil, 0644) // port off, seen within 5 s, then up to shutdownGrace
	if !closed(c, 20*time.Second) {
		t.Error("WebSocket still open after the port was turned off")
	}
	cancel()
	if err := <-done; err != nil {
		t.Error(err)
	}
}
