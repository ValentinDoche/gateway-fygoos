package gateway

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

const peerSocketEnv = "GATEWAY_TEST_PEER_SOCKET"

func getPeerUID(sock string) (string, error) {
	c := http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		DialContext: func(context.Context, string, string) (net.Conn, error) { return net.Dial("unix", sock) },
	}}
	resp, err := c.Get("http://x/")
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return string(b), err
}

// TestPeerUIDClient is the other process of
// TestPeerUIDIsTheOneOfTheConnectingProcess, not a test of its own.
func TestPeerUIDClient(t *testing.T) {
	sock := os.Getenv(peerSocketEnv)
	if sock == "" {
		t.Skip("run by TestPeerUIDIsTheOneOfTheConnectingProcess")
	}
	got, err := getPeerUID(sock)
	if err != nil {
		t.Fatal(err)
	}
	if want := fmt.Sprint(os.Getuid(), " true"); got != want {
		t.Errorf("peer = %q, want %q", got, want)
	}
}

func TestPeerUIDIsTheOneOfTheConnectingProcess(t *testing.T) {
	// Not t.TempDir: its parent is closed to other users.
	dir, err := os.MkdirTemp("", "peer")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(dir, "s.sock")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- Serve(ctx, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			uid, ok := PeerUID(r)
			fmt.Fprint(w, uid, " ", ok)
		}), sock, filepath.Join(dir, "settings"))
	}()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	var got string
	for range 50 {
		if got, err = getPeerUID(sock); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if want := fmt.Sprint(os.Getuid(), " true"); err != nil || got != want {
		t.Fatalf("peer = %q %v, want %q", got, err, want)
	}

	if os.Getuid() != 0 {
		t.Log("not root: peer with another UID not tested")
		return
	}
	// A copy, as the test binary may be in a folder closed to other users.
	bin, err := os.ReadFile("/proc/self/exe")
	if err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(dir, "client")
	if err := os.WriteFile(exe, bin, 0755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "-test.run=^TestPeerUIDClient$")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), peerSocketEnv+"="+sock)
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534}}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Errorf("as UID 65534: %v\n%s", err, out)
	}
}

func TestPeerUIDIsUnknownOutsideTheSocket(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		uid, ok := PeerUID(r)
		fmt.Fprint(w, uid, " ", ok)
	}))
	srv.Config = newServer(srv.Config.Handler, false)
	srv.Start()
	defer srv.Close()
	resp, err := http.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if b, _ := io.ReadAll(resp.Body); string(b) != "0 false" {
		t.Errorf("peer on TCP = %q, want 0 false", b)
	}
}
