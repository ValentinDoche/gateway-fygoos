package gateway

import (
	"context"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
)

// Serve serves h on the Unix socket used by the FygoOS gateway and on the TCP
// port from the settings file, re-read every 5 seconds so changes apply
// without a restart. It returns on SIGTERM or SIGINT, or when ctx is done.
func Serve(ctx context.Context, h http.Handler, socket, settings string) error {
	os.Remove(socket)
	ul, err := net.Listen("unix", socket)
	if err != nil {
		return err
	}
	os.Chmod(socket, 0666)
	go http.Serve(ul, h)
	log.Printf("listening on %s", socket)
	defer func() { ul.Close(); os.Remove(socket) }()

	var tcp *http.Server
	current, failed := "", ""
	sync := func() {
		want := ReadSettings(settings).Addr()
		if want == current {
			return
		}
		if tcp != nil {
			sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			tcp.Shutdown(sctx)
			cancel()
			log.Printf("closed %s", current)
			tcp, current = nil, ""
		}
		if want == "" {
			return
		}
		ln, err := net.Listen("tcp", want)
		if err != nil {
			if failed != want {
				log.Printf("cannot listen on %s: %v (retrying every 5 s)", want, err)
				failed = want
			}
			return
		}
		failed = ""
		tcp, current = &http.Server{Handler: h}, want
		go tcp.Serve(ln)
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
		case <-ctx.Done():
			if tcp != nil {
				tcp.Close()
			}
			return nil
		}
	}
}
