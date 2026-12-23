// SPDX-FileCopyrightText: (C) 2026 Dell Technologies
// SPDX-License-Identifier: Apache 2.0

// Package tpmquote implements the fdo.tpm-quote ServiceInfo module: the Owner
// obtains fresh TPM evidence bound to the voucher's Device Key and checks it
// against the TPM data the manufacturer recorded in the voucher.
//
// Draft FSIM: fdo-sim/fsim-repository/fdo.tpm-quote.md (message names and
// encodings are not final). Messages (go-fdo CBOR: structs are arrays in
// field order):
//
//	o -> d  active      true
//	o -> d  challenge   [nonce, [PCR index ...]]          (SHA-256 bank)
//	d -> o  evidence    tpm.AttestEvidence
//	o -> d  credential  [idObject, encSecret]             (TPM2_MakeCredential to the EK for the AK)
//	d -> o  activated   secret                            (TPM2_ActivateCredential)
//	d -> o  error       tstr
//
// The Owner accepts the evidence only if every link holds:
//
//	EK   recorded in the voucher by the manufacturer (OVEExtraInfo of the
//	     first entry, PT_TPM_EK_CERT), or an EK certificate chaining to a
//	     trusted TPM vendor CA
//	AK   a restricted signing key in the TPM with that EK (ActivateCredential)
//	DAK  certified by the AK (TPM2_Certify, Owner nonce): the quoting TPM
//	     holds the voucher's Device Key
//	PCRs quoted by the AK (TPM2_Quote, Owner nonce, same boot as the Certify)
//
// and then compares the selected PCRs with the baseline quote in the voucher
// (PT_TPM_QUOTE), if the Owner configured a baseline.
package tpmquote

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"

	"github.com/google/go-tpm/tpm2"

	"github.com/fido-device-onboard/go-fdo"
	"github.com/fido-device-onboard/go-fdo/cbor"
)

// ModuleName is the ServiceInfo module name.
const ModuleName = "fdo.tpm-quote"

// OVEExtraInfo keys of the Device Manufacturing Info app note (draft).
const (
	PTTPMEKCert = 14 // DER EK certificate
	PTTPMQuote  = 16 // CBOR TPMQuotePayload: the manufacturing-time baseline
)

// Challenge is the Owner's request.
type Challenge struct {
	Nonce []byte
	PCRs  []uint
}

// Credential is TPM2_MakeCredential output for the AK, encrypted to the EK.
type Credential struct {
	IDObject  []byte
	EncSecret []byte
}

// Baseline is a decoded, self-consistent PT_TPM_QUOTE (TPMQuotePayload):
// the PCR values the manufacturer recorded at DI. Its integrity comes from
// the manufacturer's signature over the voucher entry.
type Baseline struct {
	PCRs     []uint          // quoted PCRs, ascending (SHA-256 bank)
	Values   map[uint][]byte // value per PCR
	AKPublic []byte          // TPMT_PUBLIC of the AK that signed it (proposed key 7), if any
	EventLog []byte          // key 5, if any
}

// TPMQuotePayload keys.
const (
	qpAttest    = 0
	qpSignature = 1
	qpSelection = 2
	qpPCRValues = 3
	qpEventLog  = 5
	qpHashAlg   = 6
	qpAKPublic  = 7
)

// ParseBaseline decodes a PT_TPM_QUOTE and checks it is self-consistent:
// SHA-256 bank, key 2 (if present) is the selection inside the TPMS_ATTEST,
// and the PCR values in key 3 hash to its pcrDigest. If the AK public key
// (key 7) is present, the quote's signature must verify with it.
func ParseBaseline(b []byte) (*Baseline, error) {
	var m map[int]cbor.RawBytes
	if err := cbor.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("TPMQuotePayload: %w", err)
	}
	bstr := func(k int) ([]byte, error) {
		raw, ok := m[k]
		if !ok {
			return nil, nil
		}
		var v []byte
		if err := cbor.Unmarshal(raw, &v); err != nil {
			return nil, fmt.Errorf("TPMQuotePayload key %d: %w", k, err)
		}
		return v, nil
	}
	if raw, ok := m[qpHashAlg]; ok {
		var alg uint16
		if err := cbor.Unmarshal(raw, &alg); err != nil {
			return nil, fmt.Errorf("TPMQuotePayload key 6: %w", err)
		}
		if alg != uint16(tpm2.TPMAlgSHA256) {
			return nil, fmt.Errorf("baseline PCR bank 0x%04x not supported (SHA-256 only)", alg)
		}
	}
	attestBytes, err := bstr(qpAttest)
	if err != nil {
		return nil, err
	}
	sig, err := bstr(qpSignature)
	if err != nil {
		return nil, err
	}
	sel, err := bstr(qpSelection)
	if err != nil {
		return nil, err
	}
	values, err := bstr(qpPCRValues)
	if err != nil {
		return nil, err
	}
	bl := &Baseline{Values: map[uint][]byte{}}
	if bl.AKPublic, err = bstr(qpAKPublic); err != nil {
		return nil, err
	}
	if bl.EventLog, err = bstr(qpEventLog); err != nil {
		return nil, err
	}

	attest, err := tpm2.Unmarshal[tpm2.TPMSAttest](attestBytes)
	if err != nil {
		return nil, fmt.Errorf("baseline TPMS_ATTEST: %w", err)
	}
	if attest.Magic != tpm2.TPMGeneratedValue || attest.Type != tpm2.TPMSTAttestQuote {
		return nil, errors.New("baseline TPMS_ATTEST is not a TPM-generated quote")
	}
	qi, err := attest.Attested.Quote()
	if err != nil {
		return nil, err
	}
	sels := qi.PCRSelect.PCRSelections
	if len(sels) != 1 || sels[0].Hash != tpm2.TPMAlgSHA256 {
		return nil, errors.New("baseline quote does not select exactly the SHA-256 bank")
	}
	if sel != nil && !bytes.Equal(sel, tpm2.Marshal(qi.PCRSelect)) {
		return nil, errors.New("baseline PCR selection (key 2) differs from the quoted selection")
	}
	for i, byt := range sels[0].PCRSelect {
		for bit := range 8 {
			if byt&(1<<bit) != 0 {
				bl.PCRs = append(bl.PCRs, uint(i*8+bit))
			}
		}
	}
	if len(values) != len(bl.PCRs)*sha256.Size {
		return nil, fmt.Errorf("baseline: %d bytes of PCR values for %d PCRs", len(values), len(bl.PCRs))
	}
	if d := sha256.Sum256(values); !bytes.Equal(d[:], qi.PCRDigest.Buffer) {
		return nil, errors.New("baseline PCR values do not match the quoted PCR digest")
	}
	for i, p := range bl.PCRs {
		bl.Values[p] = values[i*sha256.Size : (i+1)*sha256.Size]
	}
	if bl.AKPublic != nil {
		ak, _, err := verifyAKPublic(bl.AKPublic)
		if err != nil {
			return nil, fmt.Errorf("baseline AK: %w", err)
		}
		if err := verifyAttestSig(attestBytes, sig, ak); err != nil {
			return nil, fmt.Errorf("baseline quote: %w", err)
		}
	}
	return bl, nil
}

// VoucherTPMData returns the EK certificate (PT_TPM_EK_CERT) and the
// baseline (PT_TPM_QUOTE) from the voucher's first entry. Either may be nil.
func VoucherTPMData(ov *fdo.Voucher) (ekCert []byte, baseline *Baseline, err error) {
	if ov == nil || len(ov.Entries) == 0 || ov.Entries[0].Payload.Val.Extra == nil {
		return nil, nil, nil
	}
	extra := ov.Entries[0].Payload.Val.Extra.Val
	ekCert = extra[PTTPMEKCert]
	if q, ok := extra[PTTPMQuote]; ok {
		if baseline, err = ParseBaseline(q); err != nil {
			return ekCert, nil, err
		}
	}
	return ekCert, baseline, nil
}

// Compare checks the selected PCRs against the baseline. It returns the PCRs
// whose values differ and those the baseline does not record.
func (b *Baseline) Compare(pcrs []uint, values [][]byte) (mismatched, unrecorded []uint) {
	for i, p := range pcrs {
		want, ok := b.Values[p]
		switch {
		case !ok:
			unrecorded = append(unrecorded, p)
		case i >= len(values) || !bytes.Equal(want, values[i]):
			mismatched = append(mismatched, p)
		}
	}
	return mismatched, unrecorded
}

// sortedUnique returns pcrs ascending without duplicates: the TPM hashes the
// quoted PCRs in ascending order and the device reports values in request
// order, so the Owner must request them ascending.
func sortedUnique(pcrs []uint) []uint {
	out := slices.Clone(pcrs)
	slices.Sort(out)
	return slices.Compact(out)
}
