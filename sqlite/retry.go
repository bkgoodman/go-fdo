// SPDX-FileCopyrightText: (C) 2026 Dell Technologies
// SPDX-License-Identifier: Apache 2.0

package sqlite

import (
	"context"
	"math/rand/v2"
	"strings"
	"time"
)

// Retries of an operation that failed because the database was locked.
const busyAttempts = 5

// busyBackoff is the first pause between attempts; it doubles each time (plus jitter).
var busyBackoff = 50 * time.Millisecond

// isBusy reports whether err means another connection or process held a conflicting lock
// (SQLITE_BUSY "database is locked", SQLITE_LOCKED "database table is locked") past the busy
// timeout. Matched on the message, so it works for any database/sql SQLite driver (the
// generic DB also runs on drivers other than the one Open uses).
func isBusy(err error) bool {
	if err == nil {
		return false
	}
	s := err.Error()
	return strings.Contains(s, "database is locked") || strings.Contains(s, "database table is locked") ||
		strings.Contains(s, "SQLITE_BUSY") || strings.Contains(s, "SQLITE_LOCKED")
}

// retryBusy runs fn and, while it fails because the database is locked, runs it again from
// the start (up to busyAttempts times, with growing pauses, until ctx is done). fn must be
// the whole sequence of statements that belong together and safe to repeat as a whole:
// a lock can hit any statement in the middle, and repeating only the failed statement would
// mix the results of two attempts. Sequences must not nest retryBusy.
func retryBusy(ctx context.Context, fn func() error) error {
	delay := busyBackoff
	for attempt := 1; ; attempt++ {
		err := fn()
		if !isBusy(err) || attempt >= busyAttempts {
			return err
		}
		t := time.NewTimer(delay + rand.N(delay)) //nolint:gosec // jitter, not security relevant
		select {
		case <-ctx.Done():
			t.Stop()
			return err
		case <-t.C:
		}
		delay *= 2
	}
}
