package wfcsetup

import (
	"context"
	"time"
)

// Preserve the outstanding delay when the connection attempt ends before
// the next check. The reconnect loop must only wait for the remaining time.
func (r *Result) waitForRecheck(ctx context.Context, interval time.Duration) error {
	delay := max(r.RetryAfter, interval)
	start := time.Now()
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		r.RetryAfter = max(0, delay-time.Since(start))
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
