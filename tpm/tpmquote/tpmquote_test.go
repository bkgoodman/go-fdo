// SPDX-FileCopyrightText: (C) 2026 Dell Technologies
// SPDX-License-Identifier: Apache 2.0

package tpmquote_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport/simulator"

	"github.com/fido-device-onboard/go-fdo/cbor"
	"github.com/fido-device-onboard/go-fdo/serviceinfo"
	"github.com/fido-device-onboard/go-fdo/tpm"
	"github.com/fido-device-onboard/go-fdo/tpm/tpmquote"
)

// fixture is a simulated TPM with an EK certificate in NV (issued by a test
// "TPM vendor" CA) and a Device Key at the FDO persistent handle.
type fixture struct {
	sim       tpm.TPM
	ekCert    []byte
	otherEK   []byte // EK certificate of another TPM (another RSA key)
	ca        *x509.CertPool
	deviceKey crypto.PublicKey
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	sim, err := simulator.OpenSimulator()
	if err != nil {
		t.Fatalf("simulator: %v", err)
	}
	t.Cleanup(func() { _ = sim.Close() })
	f := &fixture{sim: sim, ca: x509.NewCertPool()}

	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test TPM vendor CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	f.ca.AddCert(caCert)
	issue := func(pub crypto.PublicKey, serial int64) []byte {
		der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(serial),
			Subject: pkix.Name{CommonName: "test EK"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
			KeyUsage: x509.KeyUsageKeyEncipherment}, caCert, pub, caKey)
		if err != nil {
			t.Fatal(err)
		}
		return der
	}

	// EK (TCG default template) and its certificate in NV.
	ek, err := tpm2.CreatePrimary{
		PrimaryHandle: tpm2.AuthHandle{Handle: tpm2.TPMRHEndorsement, Auth: tpm2.PasswordAuth(nil)},
		InPublic:      tpm2.New2B(tpm2.RSAEKTemplate),
	}.Execute(sim)
	if err != nil {
		t.Fatal(err)
	}
	ekPub, _ := ek.OutPublic.Contents()
	rsaDetail, _ := ekPub.Unique.RSA()
	f.ekCert = issue(&rsa.PublicKey{N: new(big.Int).SetBytes(rsaDetail.Buffer), E: 65537}, 2)
	_, _ = tpm2.FlushContext{FlushHandle: ek.ObjectHandle}.Execute(sim)
	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	f.otherEK = issue(&other.PublicKey, 3)
	writeNV(t, sim, tpm.EKRSACertNV, f.ekCert)

	// Device Key with the FDO template (Certify authPolicy) at DAKHandle.
	srk, err := tpm.CreateSRK(sim)
	if err != nil {
		t.Fatal(err)
	}
	dak, pub, err := tpm.CreateChildECKey(sim, *srk, tpm2.TPMECCNistP256, tpm2.TPMAlgSHA256)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (tpm2.EvictControl{
		Auth:             tpm2.AuthHandle{Handle: tpm2.TPMRHOwner, Auth: tpm2.PasswordAuth(nil)},
		ObjectHandle:     dak,
		PersistentHandle: tpm2.TPMHandle(tpm.DAKHandle),
	}).Execute(sim); err != nil {
		t.Fatal(err)
	}
	_, _ = tpm2.FlushContext{FlushHandle: dak.Handle}.Execute(sim)
	_, _ = tpm2.FlushContext{FlushHandle: srk.Handle}.Execute(sim)
	f.deviceKey = pub
	return f
}

func writeNV(t *testing.T, sim tpm.TPM, index uint32, data []byte) {
	t.Helper()
	pub := tpm2.TPMSNVPublic{
		NVIndex: tpm2.TPMHandle(index), NameAlg: tpm2.TPMAlgSHA256,
		Attributes: tpm2.TPMANV{AuthRead: true, AuthWrite: true, OwnerRead: true, NoDA: true, NT: tpm2.TPMNTOrdinary},
		DataSize:   uint16(len(data)), //nolint:gosec // test certificates are < 64 KiB
	}
	if _, err := (tpm2.NVDefineSpace{
		AuthHandle: tpm2.AuthHandle{Handle: tpm2.TPMRHOwner, Auth: tpm2.PasswordAuth(nil)},
		PublicInfo: tpm2.New2B(pub),
	}).Execute(sim); err != nil {
		t.Fatal(err)
	}
	rp, err := tpm2.NVReadPublic{NVIndex: tpm2.TPMHandle(index)}.Execute(sim)
	if err != nil {
		t.Fatal(err)
	}
	for off := 0; off < len(data); off += 512 {
		end := min(off+512, len(data))
		if _, err := (tpm2.NVWrite{
			AuthHandle: tpm2.AuthHandle{Handle: tpm2.TPMHandle(index), Name: rp.NVName, Auth: tpm2.PasswordAuth(nil)},
			NVIndex:    tpm2.NamedHandle{Handle: tpm2.TPMHandle(index), Name: rp.NVName},
			Data:       tpm2.TPM2BMaxNVBuffer{Buffer: data[off:end]},
			Offset:     uint16(off),
		}).Execute(sim); err != nil {
			t.Fatal(err)
		}
	}
}

func (f *fixture) extend(t *testing.T, pcr uint32, text string) {
	t.Helper()
	d := sha256.Sum256([]byte(text))
	if _, err := (tpm2.PCRExtend{
		PCRHandle: tpm2.AuthHandle{Handle: tpm2.TPMHandle(pcr), Auth: tpm2.PasswordAuth(nil)},
		Digests:   tpm2.TPMLDigestValues{Digests: []tpm2.TPMTHA{{HashAlg: tpm2.TPMAlgSHA256, Digest: d[:]}}},
	}).Execute(f.sim); err != nil {
		t.Fatal(err)
	}
}

// baseline makes a PT_TPM_QUOTE like go-fdo-quick-di -tpm-record-pcrs.
func (f *fixture) baseline(t *testing.T, pcrs []uint) []byte {
	t.Helper()
	nonce := make([]byte, 32)
	_, _ = rand.Read(nonce)
	ev, err := tpm.AttestDeviceKey(f.sim, nonce, pcrs, tpm.AttestOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var values []byte
	for _, v := range ev.PCRValues {
		values = append(values, v...)
	}
	sel := tpm2.TPMLPCRSelection{PCRSelections: []tpm2.TPMSPCRSelection{{Hash: tpm2.TPMAlgSHA256, PCRSelect: tpm.PCRBitmap(pcrs)}}}
	b, err := cbor.Marshal(map[int]any{
		0: ev.QuoteInfo, 1: ev.QuoteSig, 2: tpm2.Marshal(sel), 3: values, 4: nonce, 6: uint16(tpm2.TPMAlgSHA256), 7: ev.AKPublic,
	})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// run drives one fdo.tpm-quote exchange between o and d in process.
func (f *fixture) run(t *testing.T, o *tpmquote.Owner, d *tpmquote.Device) (tpmquote.Result, error) {
	t.Helper()
	var result tpmquote.Result
	o.OnResult = func(_ context.Context, r tpmquote.Result) { result = r }
	o.Logf = t.Logf
	d.Logf = func(format string, args ...any) { t.Logf("device: "+format, args...) }
	if d.TPM == nil {
		d.TPM = func() (tpm.TPM, error) { return f.sim, nil }
	}
	ctx := serviceinfo.Context(context.Background(), nil, []*x509.Certificate{{PublicKey: f.deviceKey}})
	for range 10 {
		p := serviceinfo.NewProducer(tpmquote.ModuleName, 1300)
		_, done, err := o.ProduceInfo(ctx, p)
		if err != nil || done {
			return result, err
		}
		for _, kv := range p.ServiceInfo() {
			var names []string
			replies := map[string]*bytes.Buffer{}
			respond := func(m string) io.Writer {
				names = append(names, m)
				replies[m] = new(bytes.Buffer)
				return replies[m]
			}
			msg := strings.TrimPrefix(kv.Key, tpmquote.ModuleName+":")
			if err := d.Receive(ctx, msg, bytes.NewReader(kv.Val), respond, func() {}); err != nil {
				t.Fatalf("device %s: %v", msg, err)
			}
			for _, n := range names {
				if err := o.HandleInfo(ctx, n, replies[n]); err != nil {
					return result, err
				}
			}
		}
	}
	t.Fatal("exchange did not finish")
	return result, nil
}

func parse(t *testing.T, b []byte) *tpmquote.Baseline {
	t.Helper()
	bl, err := tpmquote.ParseBaseline(b)
	if err != nil {
		t.Fatal(err)
	}
	return bl
}

func TestOwnerDevice(t *testing.T) {
	f := newFixture(t)
	f.extend(t, 16, "factory image")
	pcrs := []uint{0, 7, 16}
	bl := parse(t, f.baseline(t, []uint{0, 1, 2, 3, 4, 5, 6, 7, 16}))

	t.Run("enforce, PCRs match the baseline", func(t *testing.T) {
		r, err := f.run(t, &tpmquote.Owner{PCRs: pcrs, VoucherEK: f.ekCert, Baseline: bl, Enforce: true}, &tpmquote.Device{})
		if err != nil || !r.Passed || !r.Verified || !r.Compared || len(r.Mismatched) != 0 || r.Anchor != "voucher" {
			t.Fatalf("err %v, result %+v", err, r)
		}
		if r.AKMatchesBaseline == nil || !*r.AKMatchesBaseline {
			t.Errorf("AK should match the baseline's AK (same TPM, fixed template)")
		}
	})
	t.Run("verify only (no baseline), TPM CA anchor", func(t *testing.T) {
		r, err := f.run(t, &tpmquote.Owner{PCRs: pcrs, Roots: f.ca, Enforce: true}, &tpmquote.Device{})
		if err != nil || !r.Passed || r.Compared || r.Anchor != "tpm-ca" {
			t.Fatalf("err %v, result %+v", err, r)
		}
	})
	t.Run("PCR not recorded in the baseline", func(t *testing.T) {
		r, err := f.run(t, &tpmquote.Owner{PCRs: []uint{7, 17}, VoucherEK: f.ekCert, Baseline: bl, Enforce: true}, &tpmquote.Device{})
		if err == nil || r.Passed || !slices.Equal(r.Unrecorded, []uint{17}) {
			t.Fatalf("err %v, result %+v", err, r)
		}
	})

	// Negatives: each must fail at its own check, enforce returns an error.
	for _, tc := range []struct {
		name  string
		owner tpmquote.Owner
		dev   tpmquote.Device
		want  string
	}{
		{"voucher records another TPM's EK", tpmquote.Owner{VoucherEK: f.otherEK}, tpmquote.Device{}, "activat"},
		{"no EK anchor", tpmquote.Owner{}, tpmquote.Device{}, "no EK anchor"},
		{"stale quote nonce", tpmquote.Owner{VoucherEK: f.ekCert}, tpmquote.Device{Options: tpm.AttestOptions{QuoteNonce: make([]byte, 32)}}, "nonce"},
		{"altered quote", tpmquote.Owner{VoucherEK: f.ekCert}, tpmquote.Device{Tamper: func(ev *tpm.AttestEvidence) {
			ev.QuoteInfo = slices.Clone(ev.QuoteInfo)
			ev.QuoteInfo[len(ev.QuoteInfo)-1] ^= 1
		}}, "quote"},
		{"altered PCR value", tpmquote.Owner{VoucherEK: f.ekCert}, tpmquote.Device{Tamper: func(ev *tpm.AttestEvidence) {
			ev.PCRValues[0] = bytes.Repeat([]byte{0xff}, 32)
		}}, "do not match the quoted PCR digest"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := tc.owner
			o.PCRs, o.Enforce = pcrs, true
			r, err := f.run(t, &o, &tc.dev)
			if err == nil || r.Passed || r.Verified || !strings.Contains(r.Error, tc.want) {
				t.Fatalf("err %v, result %+v, want error containing %q", err, r, tc.want)
			}
		})
	}

	// Changed boot state after the baseline was recorded.
	f.extend(t, 16, "tampered bootloader")
	t.Run("enforce, PCR 16 changed", func(t *testing.T) {
		r, err := f.run(t, &tpmquote.Owner{PCRs: pcrs, VoucherEK: f.ekCert, Baseline: bl, Enforce: true}, &tpmquote.Device{})
		if err == nil || r.Passed || !r.Verified || !slices.Equal(r.Mismatched, []uint{16}) {
			t.Fatalf("err %v, result %+v", err, r)
		}
	})
	t.Run("audit, PCR 16 changed: reported, TO2 goes on", func(t *testing.T) {
		r, err := f.run(t, &tpmquote.Owner{PCRs: pcrs, VoucherEK: f.ekCert, Baseline: bl}, &tpmquote.Device{})
		if err != nil || r.Passed || !slices.Equal(r.Mismatched, []uint{16}) {
			t.Fatalf("err %v, result %+v", err, r)
		}
	})
	t.Run("enforce, only unchanged PCRs selected", func(t *testing.T) {
		r, err := f.run(t, &tpmquote.Owner{PCRs: []uint{0, 7}, VoucherEK: f.ekCert, Baseline: bl, Enforce: true}, &tpmquote.Device{})
		if err != nil || !r.Passed {
			t.Fatalf("err %v, result %+v", err, r)
		}
	})
}

func TestParseBaseline(t *testing.T) {
	f := newFixture(t)
	good := f.baseline(t, []uint{0, 7})
	bl := parse(t, good)
	if !slices.Equal(bl.PCRs, []uint{0, 7}) || len(bl.Values[7]) != 32 || bl.AKPublic == nil {
		t.Fatalf("baseline %+v", bl)
	}
	mutate := func(k int, f func(v []byte) []byte) []byte {
		var m map[int]cbor.RawBytes
		if err := cbor.Unmarshal(good, &m); err != nil {
			t.Fatal(err)
		}
		var v []byte
		_ = cbor.Unmarshal(m[k], &v)
		raw, _ := cbor.Marshal(f(slices.Clone(v)))
		m[k] = raw
		out, _ := cbor.Marshal(m)
		return out
	}
	for name, tc := range map[string]struct {
		b    []byte
		want string
	}{
		"altered PCR value":   {mutate(3, func(v []byte) []byte { v[0] ^= 1; return v }), "do not match the quoted PCR digest"},
		"missing PCR value":   {mutate(3, func(v []byte) []byte { return v[:32] }), "bytes of PCR values"},
		"altered signed data": {mutate(0, func(v []byte) []byte { v[len(v)-1] ^= 1; return v }), "PCR"},
		"other AK":            {mutate(7, func(v []byte) []byte { v[len(v)-1] ^= 1; return v }), "AK"},
		"not CBOR":            {[]byte{0xff}, "TPMQuotePayload"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := tpmquote.ParseBaseline(tc.b)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err %v, want %q", err, tc.want)
			}
		})
	}
}
