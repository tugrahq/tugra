// Package maintenance runs the periodic clean-up of the database.
package maintenance

import (
	"context"
	"log/slog"
	"time"
)

// Task is clean-up work that is safe to run on every replica at once.
type Task struct {
	Name string
	Run  func(context.Context) error
}

// Run runs every task each interval until ctx ends. A failing task is logged
// and tried again at the next interval.
func Run(ctx context.Context, logger *slog.Logger, interval time.Duration, tasks ...Task) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			for _, task := range tasks {
				if err := task.Run(ctx); err != nil && ctx.Err() == nil {
					logger.Error("maintenance failed", "task", task.Name, "error", err.Error())
				}
			}
		}
	}
}
