// SPDX-FileCopyrightText: (C) 2026 Dell Technologies
// SPDX-License-Identifier: Apache 2.0

package tpmquote

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"math/big"

	"github.com/google/go-tpm/tpm2"

	"github.com/fido-device-onboard/go-fdo/cbor"
	"github.com/fido-device-onboard/go-fdo/serviceinfo"
	"github.com/fido-device-onboard/go-fdo/tpm"
)

// Result is the outcome of one fdo.tpm-quote run, reported to OnResult.
type Result struct {
	// Verified: the evidence chain holds (EK anchor, AK genuine, Device Key
	// certified, quote fresh, credential activated).
	Verified bool
	// Anchor of the EK: "voucher" (PT_TPM_EK_CERT) or "tpm-ca".
	Anchor string
	// PCRs quoted and their values (SHA-256 bank), in PCR order.
	PCRs   []uint
	Values [][]byte
	// Compared: a baseline was configured. Mismatched PCRs differ from it;
	// Unrecorded PCRs were selected but the baseline does not record them.
	Compared   bool
	Mismatched []uint
	Unrecorded []uint
	// AKMatchesBaseline: the AK equals the one that signed the baseline
	// (same TPM, same fixed template); nil if the baseline has no AK.
	AKMatchesBaseline *bool
	// Passed: Verified, and if Compared, no mismatched or unrecorded PCRs.
	Passed bool
	// Error says why it did not pass.
	Error string
}

// Owner is the Owner side of fdo.tpm-quote. Configure it per device; it is
// used for one TO2 session.
type Owner struct {
	// PCRs to quote (SHA-256 bank) and, with a Baseline, to compare.
	PCRs []uint
	// VoucherEK is the voucher's PT_TPM_EK_CERT, if any.
	VoucherEK []byte
	// Roots and Intermediates (concatenated DER) anchor the device's EK
	// certificate when the voucher records none.
	Roots         *x509.CertPool
	Intermediates []byte
	// Baseline from the voucher (PT_TPM_QUOTE); nil = verify only.
	Baseline *Baseline
	// Enforce fails TO2 unless the result passes; otherwise (audit) the
	// result is only reported and TO2 goes on.
	Enforce bool
	// OnResult, if set, receives the result once.
	OnResult func(context.Context, Result)
	// Logf, if set, receives progress lines.
	Logf func(format string, args ...any)

	state    int // 0 send challenge, 1 await evidence, 2 send credential, 3 await activated, 4 done
	nonce    []byte
	secret   []byte
	cred     Credential
	result   Result
	reported bool
}

var _ serviceinfo.OwnerModule = (*Owner)(nil)

func (o *Owner) logf(format string, args ...any) {
	if o.Logf != nil {
		o.Logf(format, args...)
	}
}

// finish reports the result once. In enforce mode a failed result is an
// error (TO2 fails); in audit mode the module just ends.
func (o *Owner) finish(ctx context.Context, err error) error {
	o.state = 4
	if err != nil {
		o.result.Error = err.Error()
		o.logf("FAIL  %v", err)
	}
	if o.result.Verified && o.result.Compared && len(o.result.Mismatched)+len(o.result.Unrecorded) > 0 && o.result.Error == "" {
		o.result.Error = fmt.Sprintf("PCRs differ from the voucher baseline: mismatched %v, not recorded %v", o.result.Mismatched, o.result.Unrecorded)
	}
	o.result.Passed = o.result.Verified && o.result.Error == ""
	if !o.reported {
		o.reported = true
		if o.OnResult != nil {
			o.OnResult(ctx, o.result)
		}
	}
	if !o.result.Passed && o.Enforce {
		return fmt.Errorf("%s: %s", ModuleName, o.result.Error)
	}
	if !o.result.Passed {
		o.logf("AUDIT not passed (%s); onboarding continues", o.result.Error)
	}
	return nil
}

// HandleInfo implements serviceinfo.OwnerModule.
func (o *Owner) HandleInfo(ctx context.Context, messageName string, messageBody io.Reader) error {
	switch messageName {
	case "active":
		var active bool
		if err := cbor.NewDecoder(messageBody).Decode(&active); err != nil {
			return err
		}
		if !active {
			return o.finish(ctx, errors.New("device module not active"))
		}
		return nil
	case "error":
		var msg string
		_ = cbor.NewDecoder(messageBody).Decode(&msg)
		return o.finish(ctx, fmt.Errorf("device error: %s", msg))
	case "evidence":
		if o.state != 1 {
			return o.finish(ctx, errors.New("unexpected evidence"))
		}
		var ev tpm.AttestEvidence
		if err := cbor.NewDecoder(messageBody).Decode(&ev); err != nil {
			return o.finish(ctx, fmt.Errorf("decoding evidence: %w", err))
		}
		cred, err := o.verify(ctx, &ev)
		if err != nil {
			return o.finish(ctx, err)
		}
		o.cred, o.state = *cred, 2
		return nil
	case "activated":
		if o.state != 3 {
			return o.finish(ctx, errors.New("unexpected activation"))
		}
		var secret []byte
		if err := cbor.NewDecoder(messageBody).Decode(&secret); err != nil {
			return o.finish(ctx, err)
		}
		if !bytes.Equal(secret, o.secret) {
			return o.finish(ctx, errors.New("credential activation: wrong secret (the AK is not in the TPM with this EK)"))
		}
		o.logf("PASS  AK is in the TPM with that EK (ActivateCredential returned the secret)")
		o.result.Verified = true
		o.logf("VERIFIED: PCR quote is from the TPM that holds the voucher's Device Key, whose EK is anchored above")
		if o.result.Compared {
			if len(o.result.Mismatched)+len(o.result.Unrecorded) == 0 {
				o.logf("PASS  PCRs %v match the voucher baseline", o.result.PCRs)
			} else {
				o.logf("FAIL  PCRs differ from the voucher baseline: mismatched %v, not recorded %v", o.result.Mismatched, o.result.Unrecorded)
			}
		}
		return o.finish(ctx, nil)
	default:
		return nil
	}
}

// ProduceInfo implements serviceinfo.OwnerModule.
func (o *Owner) ProduceInfo(ctx context.Context, producer *serviceinfo.Producer) (blockPeer, moduleDone bool, _ error) {
	switch o.state {
	case 0:
		o.PCRs = sortedUnique(o.PCRs)
		if len(o.PCRs) == 0 || o.PCRs[len(o.PCRs)-1] > 23 {
			return false, false, o.finish(ctx, fmt.Errorf("invalid PCR selection %v", o.PCRs))
		}
		o.nonce = make([]byte, 32)
		if _, err := rand.Read(o.nonce); err != nil {
			return false, false, err
		}
		body, err := cbor.Marshal(Challenge{Nonce: o.nonce, PCRs: o.PCRs})
		if err != nil {
			return false, false, err
		}
		if err := producer.WriteChunk("active", []byte{0xf5}); err != nil {
			return false, false, err
		}
		if err := producer.WriteChunk("challenge", body); err != nil {
			return false, false, err
		}
		o.logf("sent challenge: nonce %x, PCRs %v (sha256)", o.nonce, o.PCRs)
		o.state = 1
	case 2:
		body, err := cbor.Marshal(o.cred)
		if err != nil {
			return false, false, err
		}
		if err := producer.WriteChunk("credential", body); err != nil {
			return false, false, err
		}
		o.logf("sent MakeCredential challenge for the AK, encrypted to the EK")
		o.state = 3
	case 4:
		return false, true, nil
	}
	return false, false, nil
}

// ekAnchor picks the EK to trust: the manufacturer's record in the voucher
// first, else the device's EK certificate if it chains to a trusted TPM CA.
func (o *Owner) ekAnchor(deviceEKCert, deviceEKChain []byte) (*rsa.PublicKey, error) {
	if o.VoucherEK != nil {
		c, k, err := tpm.ParseEKCert(o.VoucherEK)
		if err != nil {
			return nil, fmt.Errorf("voucher EK: %w", err)
		}
		o.result.Anchor = "voucher"
		o.logf("PASS  EK anchored by the manufacturer: PT_TPM_EK_CERT in the voucher, %q; device reports the same EK certificate: %v",
			c.Subject.String(), bytes.Equal(o.VoucherEK, deviceEKCert))
		return k, nil
	}
	if o.Roots == nil {
		return nil, errors.New("no EK anchor: the voucher records no EK and no TPM CA is configured")
	}
	c, k, err := tpm.ParseEKCert(deviceEKCert)
	if err != nil {
		return nil, err
	}
	if err := tpm.VerifyEKCertChain(c, append(append([]byte(nil), o.Intermediates...), deviceEKChain...), o.Roots); err != nil {
		return nil, fmt.Errorf("EK certificate does not chain to the trusted TPM CA: %w", err)
	}
	o.result.Anchor = "tpm-ca"
	o.logf("PASS  EK certificate %q chains to the trusted TPM CA (issuer %q)", c.Subject.String(), c.Issuer.String())
	return k, nil
}

// verify checks everything except the credential activation and returns the
// MakeCredential challenge for it.
func (o *Owner) verify(ctx context.Context, ev *tpm.AttestEvidence) (*Credential, error) {
	ek, err := o.ekAnchor(ev.EKCert, ev.EKChain)
	if err != nil {
		return nil, err
	}
	ak, akName, err := tpm.VerifyAK(ev.AKPublic)
	if err != nil {
		return nil, err
	}
	o.logf("PASS  AK is a restricted, fixedTPM signing key (name %x)", akName)

	chain, ok := serviceinfo.DeviceCertificateFromContext(ctx)
	if !ok || len(chain) == 0 {
		return nil, errors.New("no device certificate in the voucher to compare the Device Key with")
	}
	certify, dakName, err := tpm.VerifyCertify(ev, ak, o.nonce, chain[0].PublicKey)
	if err != nil {
		return nil, err
	}
	o.logf("PASS  AK certified the voucher's Device Key (TPM2_Certify, nonce matches, fixedTPM; name %x)", dakName)

	if err := tpm.VerifyQuote(ev, ak, o.nonce, o.PCRs, certify); err != nil {
		return nil, err
	}
	o.logf("PASS  AK quoted PCRs %v (nonce matches, digest matches the values, same boot as the Certify)", o.PCRs)
	o.result.PCRs, o.result.Values = o.PCRs, ev.PCRValues
	if o.Baseline != nil {
		o.result.Compared = true
		o.result.Mismatched, o.result.Unrecorded = o.Baseline.Compare(o.PCRs, ev.PCRValues)
		if o.Baseline.AKPublic != nil {
			same := bytes.Equal(o.Baseline.AKPublic, ev.AKPublic)
			o.result.AKMatchesBaseline = &same
		}
	}
	for i, p := range o.PCRs {
		mark := ""
		if o.Baseline != nil {
			switch want, ok := o.Baseline.Values[p]; {
			case !ok:
				mark = "  (not in baseline)"
			case bytes.Equal(want, ev.PCRValues[i]):
				mark = "  = baseline"
			default:
				mark = fmt.Sprintf("  != baseline %x", want)
			}
		}
		o.logf("      PCR[%2d] sha256 %x%s", p, ev.PCRValues[i], mark)
	}

	o.secret = make([]byte, 32)
	if _, err := rand.Read(o.secret); err != nil {
		return nil, err
	}
	idObject, encSecret, err := tpm.MakeAKCredential(ek, akName, o.secret)
	if err != nil {
		return nil, fmt.Errorf("MakeCredential: %w", err)
	}
	return &Credential{IDObject: idObject, EncSecret: encSecret}, nil
}

func verifyAKPublic(public []byte) (*ecdsa.PublicKey, []byte, error) { return tpm.VerifyAK(public) }

// verifyAttestSig checks an AK's ECDSA signature over a TPMS_ATTEST.
func verifyAttestSig(info, sig []byte, ak *ecdsa.PublicKey) error {
	s, err := tpm2.Unmarshal[tpm2.TPMTSignature](sig)
	if err != nil {
		return fmt.Errorf("signature: %w", err)
	}
	es, err := s.Signature.ECDSA()
	if err != nil {
		return fmt.Errorf("signature: %w", err)
	}
	digest := sha256.Sum256(info)
	if !ecdsa.Verify(ak, digest[:], new(big.Int).SetBytes(es.SignatureR.Buffer), new(big.Int).SetBytes(es.SignatureS.Buffer)) {
		return errors.New("AK signature does not verify")
	}
	return nil
}
