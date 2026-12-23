// SPDX-FileCopyrightText: (C) 2026 Dell Technologies
// SPDX-License-Identifier: Apache 2.0

package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"log"
	"os"
	"path/filepath"

	"github.com/fido-device-onboard/go-fdo"
	"github.com/fido-device-onboard/go-fdo/tpm/tpmquote"
)

// fdo.tpm-quote: see the tpm/tpmquote package. The example server runs the
// Owner side with -tpm-quote; the voucher's PT_TPM_EK_CERT anchors the EK,
// else -tpm-quote-ca. With -tpm-quote-baseline the quoted PCRs are also
// compared with the voucher's PT_TPM_QUOTE; -tpm-quote-audit reports a
// failure instead of failing TO2.
const tpmQuoteModule = tpmquote.ModuleName

func tqLog(format string, args ...any) { log.Printf("[fdo.tpm-quote] "+format, args...) }

func newTPMQuoteOwner(caFile string, pcrs []uint, ov *fdo.Voucher, baseline, audit bool) (*tpmquote.Owner, error) {
	ek, bl, err := tpmquote.VoucherTPMData(ov)
	if err != nil {
		return nil, fmt.Errorf("voucher TPM data: %w", err)
	}
	o := &tpmquote.Owner{PCRs: pcrs, VoucherEK: ek, Enforce: !audit, Logf: tqLog,
		OnResult: func(_ context.Context, r tpmquote.Result) {
			tqLog("RESULT passed=%v verified=%v anchor=%s compared=%v mismatched=%v unrecorded=%v %s",
				r.Passed, r.Verified, r.Anchor, r.Compared, r.Mismatched, r.Unrecorded, r.Error)
		}}
	if baseline {
		if bl == nil {
			return nil, fmt.Errorf("-tpm-quote-baseline: the voucher records no PT_TPM_QUOTE baseline")
		}
		o.Baseline = bl
		tqLog("baseline from the voucher: PCRs %v", bl.PCRs)
	}
	if caFile == "" {
		return o, nil
	}
	pemBytes, err := os.ReadFile(filepath.Clean(caFile))
	if err != nil {
		return nil, err
	}
	o.Roots = x509.NewCertPool()
	n := 0
	for block, rest := pem.Decode(pemBytes); block != nil; block, rest = pem.Decode(rest) {
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", caFile, err)
		}
		// Self-signed certificates are trust anchors; the others are
		// intermediates (e.g. Intel ODCA issuing CAs not stored in the TPM).
		if bytes.Equal(c.RawSubject, c.RawIssuer) && c.CheckSignatureFrom(c) == nil {
			o.Roots.AddCert(c)
			n++
		} else {
			o.Intermediates = append(o.Intermediates, c.Raw...)
		}
	}
	if n == 0 {
		return nil, fmt.Errorf("%s: no self-signed root certificate", caFile)
	}
	return o, nil
}
