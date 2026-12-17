// SPDX-FileCopyrightText: (C) 2026 Dell Technologies
// SPDX-License-Identifier: Apache 2.0

package transfer_test

import (
	"bytes"
	"context"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	fdo "github.com/fido-device-onboard/go-fdo"
	"github.com/fido-device-onboard/go-fdo/transfer"
)

// postVoucherFile posts a multipart push request with the given file content.
func postVoucherFile(t *testing.T, url string, content []byte) *http.Response {
	t.Helper()
	body := &bytes.Buffer{}
	w := multipart.NewWriter(body)
	part, err := w.CreateFormFile("voucher", "test.fdoov")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = part.Write(content)
	_ = w.Close()
	resp, err := http.Post(url, w.FormDataContentType(), body) //nolint:noctx,gosec // test server URL
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

// TestPushReceiverAcceptsPEMAndCBOR: the spec requires PEM "OWNERSHIP VOUCHER";
// raw CBOR stays accepted (mutual agreement). Other PEM types are rejected.
func TestPushReceiverAcceptsPEMAndCBOR(t *testing.T) {
	store := NewMemoryVoucherStore()
	ts := httptest.NewServer(&transfer.HTTPPushReceiver{Store: store})
	defer ts.Close()

	for name, enc := range map[string]func([]byte) []byte{
		"pem":  fdo.FormatVoucherCBORToPEM,
		"cbor": func(b []byte) []byte { return b },
	} {
		ov, raw := createTestVoucher(t)
		resp := postVoucherFile(t, ts.URL, enc(raw))
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: expected 200, got %d", name, resp.StatusCode)
		}
		stored, err := store.Load(context.Background(), fmt.Sprintf("%x", ov.Header.Val.GUID[:]))
		if err != nil {
			t.Fatalf("%s: voucher not stored: %v", name, err)
		}
		if !bytes.Equal(stored.Raw, raw) {
			t.Errorf("%s: stored Raw is not the voucher CBOR", name)
		}
	}

	_, raw := createTestVoucher(t)
	bad := pem.EncodeToMemory(&pem.Block{Type: "FDO OWNERSHIP VOUCHER", Bytes: raw})
	resp := postVoucherFile(t, ts.URL, bad)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("wrong PEM type: expected 400, got %d", resp.StatusCode)
	}
}

// rejectingStore rejects every voucher with a fixed PushError.
type rejectingStore struct {
	*MemoryVoucherStore
	err error
}

func (s rejectingStore) Save(context.Context, *transfer.VoucherData) (string, error) {
	return "", s.err
}

// TestPushReceiverStoreRejection: a *PushError from Save sets the response status.
func TestPushReceiverStoreRejection(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want int
	}{
		{&transfer.PushError{StatusCode: http.StatusConflict, Body: "duplicate"}, http.StatusConflict},
		{fmt.Errorf("wrapped: %w", &transfer.PushError{StatusCode: http.StatusForbidden, Body: "not ours"}), http.StatusForbidden},
		{errors.New("disk full"), http.StatusInternalServerError},
	} {
		ts := httptest.NewServer(&transfer.HTTPPushReceiver{Store: rejectingStore{NewMemoryVoucherStore(), tc.err}})
		_, raw := createTestVoucher(t)
		resp := postVoucherFile(t, ts.URL, fdo.FormatVoucherCBORToPEM(raw))
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		ts.Close()
		if resp.StatusCode != tc.want {
			t.Errorf("%v: expected %d, got %d (%s)", tc.err, tc.want, resp.StatusCode, b)
		}
	}
}

// TestPushSenderSendsPEM: the sender sends the spec's PEM form with the voucher MIME type.
func TestPushSenderSendsPEM(t *testing.T) {
	var gotType string
	var gotBody []byte
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseMultipartForm(1 << 20); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		f, hdr, err := r.FormFile("voucher")
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		gotType = hdr.Header.Get("Content-Type")
		gotBody, _ = io.ReadAll(f)
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	ov, raw := createTestVoucher(t)
	data := &transfer.VoucherData{VoucherInfo: transfer.VoucherInfo{GUID: "g"}, Voucher: ov, Raw: raw}
	if err := (&transfer.HTTPPushSender{HTTPClient: ts.Client()}).Push(context.Background(), transfer.PushDestination{URL: ts.URL}, data); err != nil {
		t.Fatal(err)
	}
	if gotType != transfer.VoucherMIMEType {
		t.Errorf("part Content-Type %q, want %q", gotType, transfer.VoucherMIMEType)
	}
	if !strings.HasPrefix(string(gotBody), "-----BEGIN OWNERSHIP VOUCHER-----") {
		t.Errorf("voucher not PEM: %.40q", gotBody)
	}
	if v, err := fdo.ParseVoucherPEM(gotBody); err != nil || v.Header.Val.GUID != ov.Header.Val.GUID {
		t.Errorf("PEM does not decode to the voucher: %v", err)
	}
}
