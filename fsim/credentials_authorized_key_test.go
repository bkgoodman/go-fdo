// SPDX-FileCopyrightText: (C) 2026 Dell Technologies
// SPDX-License-Identifier: Apache 2.0

package fsim

import (
	"testing"

	"github.com/fido-device-onboard/go-fdo/cbor"
)

const testAuthKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIECb1b7JjbIThvin1gum8LH5ctWoCCKGuUsyAQoa3ko3 operator@laptop"

func TestAuthorizedKeyCredentialRoundTrip(t *testing.T) {
	in := AuthorizedKeyCredential{PublicKey: testAuthKey, Username: "operator", Role: AccountRoleAdmin, CreateAccount: true, Comment: "ops", AdminReauth: true}
	data, err := in.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	out, err := ParseAuthorizedKeyCredential(data)
	if err != nil || out != in {
		t.Fatalf("round trip: %+v err=%v", out, err)
	}
	// Optional fields are omitted on the wire.
	minimal, _ := AuthorizedKeyCredential{PublicKey: testAuthKey, Username: "bob", Role: AccountRoleGuest}.Marshal()
	var m map[int]any
	if err := cbor.Unmarshal(minimal, &m); err != nil || len(m) != 3 || m[-1] != testAuthKey || m[-2] != "bob" || m[-3] != "guest" {
		t.Fatalf("minimal map (integer keys -1..-3): %v err=%v", m, err)
	}
	// First-draft text keys are still accepted when parsing.
	legacy, _ := cbor.Marshal(map[string]any{"public_key": testAuthKey, "username": "bob", "role": "user", "create_account": true})
	if a, err := ParseAuthorizedKeyCredential(legacy); err != nil || a.Username != "bob" || !a.CreateAccount || a.Role != "user" {
		t.Fatalf("legacy text keys: %+v %v", a, err)
	}
	if CredentialTypeNames[CredentialTypeAuthorizedKey] != "authorized_key" || CredentialTypeFlow[CredentialTypeAuthorizedKey] != "provisioned" {
		t.Fatal("type 6 not registered as provisioned authorized_key")
	}
}

func TestAuthorizedKeyCredentialRejects(t *testing.T) {
	good := AuthorizedKeyCredential{PublicKey: testAuthKey, Username: "operator", Role: AccountRoleUser}
	bad := map[string]AuthorizedKeyCredential{}
	for name, mut := range map[string]func(*AuthorizedKeyCredential){
		"role":         func(a *AuthorizedKeyCredential) { a.Role = "root" },
		"empty role":   func(a *AuthorizedKeyCredential) { a.Role = "" },
		"empty user":   func(a *AuthorizedKeyCredential) { a.Username = "" },
		"path user":    func(a *AuthorizedKeyCredential) { a.Username = "../root" },
		"newline user": func(a *AuthorizedKeyCredential) { a.Username = "a\nb" },
		"two keys":     func(a *AuthorizedKeyCredential) { a.PublicKey = testAuthKey + "\n" + testAuthKey },
		"no blob":      func(a *AuthorizedKeyCredential) { a.PublicKey = "ssh-ed25519" },
		"bad blob":     func(a *AuthorizedKeyCredential) { a.PublicKey = "ssh-ed25519 !!!" },
		"private key":  func(a *AuthorizedKeyCredential) { a.PublicKey = "-----BEGIN OPENSSH PRIVATE KEY-----" },
	} {
		a := good
		mut(&a)
		bad[name] = a
	}
	for name, a := range bad {
		if _, err := a.Marshal(); err == nil {
			t.Errorf("%s: Marshal must fail", name)
		}
	}
	for name, raw := range map[string]any{
		"not a map":        []string{"x"},
		"missing username": map[string]any{"public_key": testAuthKey, "role": "admin"},
		"role not text":    map[string]any{"public_key": testAuthKey, "username": "u", "role": 1},
		"create not bool":  map[string]any{"public_key": testAuthKey, "username": "u", "role": "user", "create_account": "yes"},
		"int: no role":     map[int]any{-1: testAuthKey, -2: "u"},
		"int: reauth text": map[int]any{-1: testAuthKey, -2: "u", -3: "admin", -6: "yes"},
	} {
		b, _ := cbor.Marshal(raw)
		if _, err := ParseAuthorizedKeyCredential(b); err == nil {
			t.Errorf("%s: Parse must fail", name)
		}
	}
}
