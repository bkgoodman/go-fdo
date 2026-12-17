// SPDX-FileCopyrightText: (C) 2026 Dell Technologies
// SPDX-License-Identifier: Apache 2.0

package fsim

import (
	"bytes"
	"context"
	"io"
	"testing"

	"github.com/fido-device-onboard/go-fdo/cbor"
)

type statusSink struct{ got []StatusReport }

func (s *statusSink) HandleStatus(_ context.Context, r StatusReport) error {
	s.got = append(s.got, r)
	return nil
}

func TestPayloadStatusRoundTrip(t *testing.T) {
	p := &Payload{StatusReports: []StatusReport{
		{Phase: "installing", Done: 3, Total: 10, ETA: 720, Message: "Installing packages"},
		{Phase: "complete", State: StatusStateDone, Done: 400, Total: 1200, Unit: "MiB", Ref: "autoinstall.yaml"},
	}}
	var sent []bytes.Buffer
	var keys []string
	respond := func(k string) io.Writer {
		keys = append(keys, k)
		sent = append(sent, bytes.Buffer{})
		return &sent[len(sent)-1]
	}
	if err := p.sendStatusReports(respond); err != nil || len(sent) != 0 {
		t.Fatal("nothing may be sent before the owner activates the module")
	}
	_ = p.Transition(true)
	if err := p.sendStatusReports(respond); err != nil || len(sent) != 2 || keys[0] != "payload-status" {
		t.Fatalf("sent %d (%v) err=%v", len(sent), keys, err)
	}
	if err := p.sendStatusReports(respond); err != nil || len(sent) != 2 {
		t.Fatal("reports must be sent once")
	}
	sink := &statusSink{}
	o := &PayloadOwner{StatusHandler: sink}
	for i := range sent {
		if err := o.receive(context.Background(), "payload-status", &sent[i], nil); err != nil {
			t.Fatal(err)
		}
	}
	if len(sink.got) != 2 || sink.got[0].Phase != "installing" || sink.got[0].Done != 3 || sink.got[0].Total != 10 || sink.got[0].ETA != 720 ||
		sink.got[1].State != StatusStateDone || sink.got[1].Unit != "MiB" || sink.got[1].Ref != "autoinstall.yaml" || sink.got[1].Received.IsZero() {
		t.Fatalf("got %+v", sink.got)
	}
	// Invalid reports are ignored: no error, no handler call, no reply.
	for _, bad := range []any{map[int]any{1: "running"}, map[int]any{0: "x", 1: "exploded"}, "not a map"} {
		b, _ := cbor.Marshal(bad)
		if err := o.receive(context.Background(), "payload-status", bytes.NewReader(b), nil); err != nil {
			t.Fatal(err)
		}
	}
	if len(sink.got) != 2 {
		t.Fatal("invalid report reached the handler")
	}
	if _, err := (StatusReport{}).MarshalCBOR(); err == nil {
		t.Fatal("report without phase must not encode")
	}
}
