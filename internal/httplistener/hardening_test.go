package httplistener

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"testing"
	"time"
)

// The listener server must bound header reads and idle keep-alive
// connections so slow or idle clients cannot hold connections open
// indefinitely. Active requests (approvals, streaming) are unaffected:
// IdleTimeout only applies between requests.
func TestRunServerTimeouts(t *testing.T) {
	orig := listenAndServe
	defer func() { listenAndServe = orig }()
	var got *http.Server
	listenAndServe = func(srv *http.Server, _ net.Listener) error {
		got = srv
		return errors.New("stop")
	}
	srv, err := New(covConfig(), Options{Audit: slog.New(slog.NewJSONHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Run(context.Background()); err == nil {
		t.Fatal("expected serve error")
	}
	if got.ReadHeaderTimeout != 10*time.Second {
		t.Fatalf("ReadHeaderTimeout = %v", got.ReadHeaderTimeout)
	}
	if got.IdleTimeout != 2*time.Minute {
		t.Fatalf("IdleTimeout = %v", got.IdleTimeout)
	}
}
