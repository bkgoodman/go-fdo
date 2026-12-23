// SPDX-FileCopyrightText: (C) 2026 Dell Technologies
// SPDX-License-Identifier: Apache 2.0

package tpmquote

import (
	"context"
	"fmt"
	"io"

	"github.com/fido-device-onboard/go-fdo/cbor"
	"github.com/fido-device-onboard/go-fdo/serviceinfo"
	"github.com/fido-device-onboard/go-fdo/tpm"
)

// Device is the device side of fdo.tpm-quote: it answers the challenge with
// tpm.AttestDeviceKey and the credential with tpm.ActivateAKCredential.
type Device struct {
	// TPM returns the TPM that holds the Device Key (e.g. the credential
	// store's connection; swtpm accepts one connection).
	TPM func() (tpm.TPM, error)
	// Logf, if set, receives progress lines.
	Logf func(format string, args ...any)
	// Tamper is a test hook: it may alter the evidence before it is sent.
	Tamper func(*tpm.AttestEvidence)
	// Options are test hooks passed to tpm.AttestDeviceKey.
	Options tpm.AttestOptions
}

var _ serviceinfo.DeviceModule = (*Device)(nil)

func (d *Device) logf(format string, args ...any) {
	if d.Logf != nil {
		d.Logf(format, args...)
	}
}

// Transition implements serviceinfo.DeviceModule.
func (d *Device) Transition(bool) error { return nil }

// Yield implements serviceinfo.DeviceModule.
func (d *Device) Yield(context.Context, func(string) io.Writer, func()) error { return nil }

// Receive implements serviceinfo.DeviceModule.
func (d *Device) Receive(_ context.Context, name string, body io.Reader, respond func(string) io.Writer, _ func()) error {
	reply := func(msg string, v any) error { return cbor.NewEncoder(respond(msg)).Encode(v) }
	fail := func(err error) error {
		d.logf("%s failed: %v", name, err)
		return reply("error", err.Error())
	}
	switch name {
	case "challenge":
		var ch Challenge
		if err := cbor.NewDecoder(body).Decode(&ch); err != nil {
			return err
		}
		t, err := d.TPM()
		if err != nil {
			return fail(err)
		}
		ev, err := tpm.AttestDeviceKey(t, ch.Nonce, ch.PCRs, d.Options)
		if err != nil {
			return fail(err)
		}
		if d.Tamper != nil {
			d.Tamper(ev)
		}
		d.logf("sent evidence: AK, EK cert (%d bytes), Certify(Device Key), Quote of PCRs %v", len(ev.EKCert), ch.PCRs)
		return reply("evidence", ev)
	case "credential":
		var c Credential
		if err := cbor.NewDecoder(body).Decode(&c); err != nil {
			return err
		}
		t, err := d.TPM()
		if err != nil {
			return fail(err)
		}
		secret, err := tpm.ActivateAKCredential(t, c.IDObject, c.EncSecret)
		if err != nil {
			return fail(fmt.Errorf("activate: %w", err))
		}
		d.logf("activated the Owner's credential for the AK with the EK")
		return reply("activated", secret)
	default:
		return nil
	}
}
