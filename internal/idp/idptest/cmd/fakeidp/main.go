// Command fakeidp serves the fake Google and Apple of package idptest on a
// loopback address, for the end-to-end run of the panel (web/e2e). It is a test
// tool: a program built with -tags fakeidp reaches it through
// TUGRA_FAKEIDP_URL, and nothing else does.
//
//	fakeidp -listen 127.0.0.1:18190
//
// The authorization endpoint shows a page with "Approve" and "Deny", so that a
// browser test signs in by clicking. The test sets the person who signs in with
// POST /control, see idptest.Fake.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"time"

	"github.com/tugrahq/tugra/internal/idp/idptest"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stderr); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "fakeidp:", err)
		os.Exit(1)
	}
}

// run serves until ctx ends. It writes the address to out once it listens.
func run(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("fakeidp", flag.ContinueOnError)
	fs.SetOutput(out)
	listen := fs.String("listen", "127.0.0.1:18190", "loopback address to serve on")
	auto := fs.Bool("auto", false, "approve at once, without the page with the buttons")
	if err := fs.Parse(args); err != nil {
		return err
	}
	host, _, err := net.SplitHostPort(*listen)
	if err != nil {
		return err
	}
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		return errors.New("-listen must be a loopback address")
	}
	l, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	f := idptest.NewFake()
	f.SetBase("http://" + l.Addr().String()) // NOSONAR: a fake provider on a loopback address, which the flag above enforces
	f.SetManualApproval(!*auto)
	srv := &http.Server{Handler: f.Handler(), ReadHeaderTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		shut, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shut)
	}()
	_, _ = fmt.Fprintln(out, "fakeidp listening on", f.URL())
	if err := srv.Serve(l); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
