// SPDX-FileCopyrightText: (C) 2024 Intel Corporation
// SPDX-License-Identifier: Apache 2.0

//go:build !tinygo

// Open is not implemented for tinygo, because it requires embedding a WASM
// runtime in the binary.

package sqlite

import (
	"database/sql"
	"fmt"
	"path/filepath"

	"github.com/ncruces/go-sqlite3/driver"    // Load database/sql driver
	_ "github.com/ncruces/go-sqlite3/embed"   // Load sqlite WASM binary
	_ "github.com/ncruces/go-sqlite3/vfs/xts" // Encryption VFS
)

// busyTimeoutMS is how long a statement waits for a database lock (SQLite busy_timeout).
const busyTimeoutMS = 10000

// Open creates or opens a SQLite database file. If a password is specified,
// then the xts VFS will be used with a text key.
//
// Every connection waits up to busyTimeoutMS for a lock held by another
// connection or process instead of failing at once with "database is
// locked". Passing any _pragma disables the driver's default busy timeout,
// so it is set explicitly.
func Open(filename, password string) (*DB, error) {
	query := fmt.Sprintf("?_pragma=foreign_keys(on)&_pragma=busy_timeout(%d)", busyTimeoutMS)
	if password != "" {
		query += fmt.Sprintf("&vfs=xts&_pragma=textkey(%q)&_pragma=temp_store(memory)", password)
	}
	connector, err := (&driver.SQLite{}).OpenConnector("file:" + filepath.Clean(filename) + query)
	if err != nil {
		return nil, fmt.Errorf("error creating sqlite connector: %w", err)
	}
	db := sql.OpenDB(connector)
	if err := Init(db); err != nil {
		return nil, err
	}
	return New(db), nil
}
