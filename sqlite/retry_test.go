// SPDX-FileCopyrightText: (C) 2026 Dell Technologies
// SPDX-License-Identifier: Apache 2.0

package sqlite

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestIsBusy(t *testing.T) {
	for _, c := range []struct {
		err  error
		busy bool
	}{
		{nil, false},
		{errors.New("sqlite3: database is locked"), true},
		{errors.New("error storing new session: sqlite3: database table is locked"), true},
		{errors.New("D1_ERROR: SQLITE_BUSY"), true},
		{errors.New("UNIQUE constraint failed: sessions.id"), false},
	} {
		if got := isBusy(c.err); got != c.busy {
			t.Errorf("isBusy(%v) = %v, want %v", c.err, got, c.busy)
		}
	}
}

func TestRetryBusy(t *testing.T) {
	defer func(d time.Duration) { busyBackoff = d }(busyBackoff)
	busyBackoff = time.Millisecond
	locked := errors.New("sqlite3: database is locked")

	// The whole function runs again from the start until it succeeds.
	calls, steps := 0, 0
	err := retryBusy(context.Background(), func() error {
		calls++
		steps++ // first statement of the sequence
		if calls < 3 {
			return locked // second statement hit a lock
		}
		steps++
		return nil
	})
	if err != nil || calls != 3 || steps != 4 {
		t.Fatalf("err=%v calls=%d steps=%d, want nil 3 4", err, calls, steps)
	}

	// Gives up after busyAttempts and returns the lock error.
	calls = 0
	if err := retryBusy(context.Background(), func() error { calls++; return locked }); !errors.Is(err, locked) || calls != busyAttempts {
		t.Fatalf("err=%v calls=%d, want locked after %d attempts", err, calls, busyAttempts)
	}

	// Other errors are not retried.
	calls = 0
	other := errors.New("no such table")
	if err := retryBusy(context.Background(), func() error { calls++; return other }); !errors.Is(err, other) || calls != 1 {
		t.Fatalf("err=%v calls=%d, want no retry", err, calls)
	}

	// A cancelled context stops the retries.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	calls = 0
	if err := retryBusy(ctx, func() error { calls++; return locked }); !errors.Is(err, locked) || calls != 1 {
		t.Fatalf("err=%v calls=%d, want 1 call with a cancelled context", err, calls)
	}
}
