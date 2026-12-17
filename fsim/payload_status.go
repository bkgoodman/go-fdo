// SPDX-FileCopyrightText: (C) 2026 Dell Technologies
// SPDX-License-Identifier: Apache 2.0

package fsim

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"time"

	"github.com/fido-device-onboard/go-fdo/cbor"
)

// Status report states (chunking-strategy.md "Status Reports").
const (
	StatusStateRunning = "running"
	StatusStateDone    = "done"
	StatusStateFailed  = "failed"
)

// StatusReport is a *-status message (device -> owner, no reply): what the device is doing now.
type StatusReport struct {
	Phase    string // required: standard phase (downloading, verifying, installing, configuring, rebooting, first-boot, complete) or free text
	State    string // optional: running (default), done, failed
	Done     uint64 // progress: Done of Total (sent when Total > 0)
	Total    uint64
	Unit     string // optional progress unit, e.g. "MiB"
	ETA      uint64 // optional: estimated seconds to completion
	Message  string // optional one-line detail
	Ref      string // optional: what the report is about, e.g. a payload name
	Received time.Time
}

// MarshalCBOR encodes the report as the StatusReport map (integer keys 0..5).
func (s StatusReport) MarshalCBOR() ([]byte, error) {
	if s.Phase == "" {
		return nil, errors.New("status report without phase")
	}
	m := map[int]any{0: s.Phase}
	if s.State != "" {
		m[1] = s.State
	}
	if s.Total > 0 {
		p := []any{s.Done, s.Total}
		if s.Unit != "" {
			p = append(p, s.Unit)
		}
		m[2] = p
	}
	if s.ETA > 0 {
		m[3] = s.ETA
	}
	if s.Message != "" {
		m[4] = s.Message
	}
	if s.Ref != "" {
		m[5] = s.Ref
	}
	return cbor.Marshal(m)
}

// ParseStatusReport decodes and checks a StatusReport map.
func ParseStatusReport(r io.Reader) (StatusReport, error) {
	var m map[int]any
	if err := cbor.NewDecoder(r).Decode(&m); err != nil {
		return StatusReport{}, fmt.Errorf("status report: %w", err)
	}
	var s StatusReport
	str := func(k int) string { v, _ := m[k].(string); return v }
	if s.Phase = str(0); s.Phase == "" {
		return s, errors.New("status report: missing phase")
	}
	s.State, s.Message, s.Ref = str(1), str(4), str(5)
	switch s.State {
	case "", StatusStateRunning, StatusStateDone, StatusStateFailed:
	default:
		return s, fmt.Errorf("status report: unknown state %q", s.State)
	}
	if p, ok := m[2].([]any); ok && len(p) >= 2 {
		s.Done, _ = toUint(p[0])
		s.Total, _ = toUint(p[1])
		if len(p) > 2 {
			s.Unit, _ = p[2].(string)
		}
	}
	s.ETA, _ = toUint(m[3])
	if len(s.Phase) > 64 || len(s.Message) > 512 || len(s.Ref) > 256 {
		return s, errors.New("status report: field too long")
	}
	return s, nil
}

func toUint(v any) (uint64, bool) {
	switch n := v.(type) {
	case uint64:
		return n, true
	case int64:
		if n >= 0 {
			return uint64(n), true
		}
	}
	return 0, false
}

// PayloadStatusHandler receives status reports on the owner side (no reply is sent).
type PayloadStatusHandler interface {
	HandleStatus(ctx context.Context, s StatusReport) error
}

// sendStatusReports sends the queued status reports (device side, once active).
func (p *Payload) sendStatusReports(respond func(string) io.Writer) error {
	if !p.active {
		return nil
	}
	for p.statusIdx < len(p.StatusReports) {
		s := p.StatusReports[p.statusIdx]
		p.statusIdx++
		if err := cbor.NewEncoder(respond("payload-status")).Encode(s); err != nil {
			return fmt.Errorf("failed to send payload-status: %w", err)
		}
		slog.Debug("fdo.payload sent status", "phase", s.Phase, "state", s.State)
	}
	return nil
}

// receiveStatus handles payload-status on the owner side: never replies, never changes protocol state.
func (p *PayloadOwner) receiveStatus(ctx context.Context, body io.Reader) error {
	s, err := ParseStatusReport(body)
	if err != nil {
		slog.Warn("fdo.payload ignoring invalid status report", "error", err)
		return nil
	}
	s.Received = time.Now().UTC()
	if p.StatusHandler == nil {
		slog.Info("fdo.payload status", "phase", s.Phase, "state", s.State, "message", s.Message)
		return nil
	}
	if err := p.StatusHandler.HandleStatus(ctx, s); err != nil {
		slog.Warn("fdo.payload status handler", "error", err)
	}
	return nil
}
