package maintenance_test

import (
	"context"
	"errors"
	"log/slog"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tugrahq/tugra/internal/maintenance"
)

func TestRunKeepsGoingAfterAFailure(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	var failing, working atomic.Int32
	done := make(chan struct{})
	go func() {
		maintenance.Run(ctx, slog.New(slog.DiscardHandler), time.Millisecond,
			maintenance.Task{Name: "failing", Run: func(context.Context) error { failing.Add(1); return errors.New("boom") }},
			maintenance.Task{Name: "working", Run: func(context.Context) error {
				if working.Add(1) == 3 {
					cancel()
				}
				return nil
			}},
		)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not stop")
	}
	if failing.Load() < 3 || working.Load() < 3 {
		t.Errorf("failing ran %d times, working %d", failing.Load(), working.Load())
	}
}
