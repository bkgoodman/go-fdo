// SPDX-FileCopyrightText: (C) 2026 Dell Technologies
// SPDX-License-Identifier: Apache 2.0

package sqlite_test

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/fido-device-onboard/go-fdo/protocol"
	"github.com/fido-device-onboard/go-fdo/sqlite"
)

func openBusyDB(t *testing.T) (*sqlite.DB, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "busy.db")
	db, err := sqlite.Open(path, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close(); _ = os.Remove(path) })
	return db, path
}

// holdWriteLock takes the database write lock (RESERVED) on a separate connection, like
// another process writing, and releases it after d.
func holdWriteLock(t *testing.T, path string, d time.Duration) (released <-chan struct{}) {
	t.Helper()
	other, err := sqlite.Open(path, "")
	if err != nil {
		t.Fatal(err)
	}
	conn, err := other.DB().Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.ExecContext(context.Background(), "BEGIN IMMEDIATE"); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		time.Sleep(d)
		_, _ = conn.ExecContext(context.Background(), "ROLLBACK")
		_ = conn.Close()
		_ = other.Close()
		close(done)
	}()
	return done
}

func newSession(t *testing.T, db *sqlite.DB) context.Context {
	t.Helper()
	token, err := db.NewToken(context.Background(), protocol.TO2Protocol)
	if err != nil {
		t.Fatal(err)
	}
	return db.TokenContext(context.Background(), token)
}

// Concurrent TO2 sessions must not fail each other with "database is locked" / "invalid
// session" (seen on an onboarding service with two devices onboarding at once).
func TestConcurrentSessions(t *testing.T) {
	db, _ := openBusyDB(t)
	var wg sync.WaitGroup
	errs := make(chan error, 1000)
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 25; i++ {
				token, err := db.NewToken(context.Background(), protocol.TO2Protocol)
				if err != nil {
					errs <- err
					return
				}
				ctx := db.TokenContext(context.Background(), token)
				if err := db.SetTokenVersion(ctx, protocol.Version200); err != nil {
					errs <- err
					return
				}
				if _, err := db.TokenProtocol(ctx); err != nil {
					errs <- err
					return
				}
				if err := db.InvalidateToken(ctx); err != nil {
					errs <- err
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}

// A write waits for another connection's write lock (busy timeout) instead of failing.
func TestWriteWaitsForLock(t *testing.T) {
	db, path := openBusyDB(t)
	_ = newSession(t, db) // creates the HMAC secret
	released := holdWriteLock(t, path, 500*time.Millisecond)
	start := time.Now()
	if _, err := db.NewToken(context.Background(), protocol.TO2Protocol); err != nil {
		t.Fatalf("NewToken while another connection held the write lock: %v", err)
	}
	if waited := time.Since(start); waited < 300*time.Millisecond {
		t.Fatalf("NewToken returned after %v: the lock was not held?", waited)
	}
	<-released
}

// Looking up a session only reads: it must not wait for (or fail on) another connection's
// write lock. It used to insert the HMAC secret on every request.
func TestSessionLookupDoesNotWrite(t *testing.T) {
	db, path := openBusyDB(t)
	ctx := newSession(t, db)
	released := holdWriteLock(t, path, 3*time.Second)
	start := time.Now()
	if _, err := db.TokenProtocol(ctx); err != nil {
		t.Fatalf("TokenProtocol while another connection held the write lock: %v", err)
	}
	if took := time.Since(start); took > time.Second {
		t.Fatalf("session lookup took %v: it waited for the write lock", took)
	}
	<-released
}
