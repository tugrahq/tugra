package api

import "time"

// SetLockWait changes how long a change waits for the management lock and
// returns a function that restores it.
func SetLockWait(d time.Duration) (restore func()) {
	old := lockWait
	lockWait = d
	return func() { lockWait = old }
}
