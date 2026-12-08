// SPDX-FileCopyrightText: (C) 2026 Dell Technologies
// SPDX-License-Identifier: Apache 2.0

package fsim

import (
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"unicode"

	"github.com/fido-device-onboard/go-fdo/cbor"
)

// Account roles of an authorized_key credential (fdo.credentials AccountRole).
const (
	AccountRoleAdmin = "admin"
	AccountRoleUser  = "user"
	AccountRoleGuest = "guest"
)

// AuthorizedKeyCredential is the data of an authorized_key Provisioned Credential (type 6):
// the owner grants the holder of a key pair login access to an account on the device, which
// installs PublicKey for Username (for SSH: that account's authorized_keys). Role is OS-neutral;
// the device maps it to its own privilege mechanism.
type AuthorizedKeyCredential struct {
	PublicKey     string // one key, OpenSSH authorized_keys format
	Username      string
	Role          string // AccountRoleAdmin, AccountRoleUser or AccountRoleGuest
	CreateAccount bool   // create the account if it does not exist
	Comment       string
}

// Validate checks the fields a device must be able to rely on before applying the credential.
// Devices apply their own, stricter account policy on top (e.g. refusing system accounts).
func (a AuthorizedKeyCredential) Validate() error {
	switch a.Role {
	case AccountRoleAdmin, AccountRoleUser, AccountRoleGuest:
	default:
		return fmt.Errorf("authorized_key: unknown role %q", a.Role)
	}
	if a.Username == "" || strings.ContainsAny(a.Username, "/\\:@\x00") || strings.IndexFunc(a.Username, unicode.IsControl) >= 0 ||
		strings.TrimSpace(a.Username) != a.Username {
		return fmt.Errorf("authorized_key: invalid username %q", a.Username)
	}
	f := strings.Fields(a.PublicKey)
	if len(f) < 2 || strings.IndexFunc(a.PublicKey, unicode.IsControl) >= 0 {
		return errors.New("authorized_key: public_key is not one OpenSSH-format key")
	}
	if _, err := base64.StdEncoding.DecodeString(f[1]); err != nil {
		return errors.New("authorized_key: public_key blob is not base64")
	}
	return nil
}

// Marshal encodes the credential as the CBOR map AuthorizedKeyCredential (text keys).
func (a AuthorizedKeyCredential) Marshal() ([]byte, error) {
	if err := a.Validate(); err != nil {
		return nil, err
	}
	m := map[string]any{"public_key": a.PublicKey, "username": a.Username, "role": a.Role}
	if a.CreateAccount {
		m["create_account"] = true
	}
	if a.Comment != "" {
		m["comment"] = a.Comment
	}
	return cbor.Marshal(m)
}

// ParseAuthorizedKeyCredential decodes and validates authorized_key credential data.
func ParseAuthorizedKeyCredential(data []byte) (AuthorizedKeyCredential, error) {
	var m map[string]any
	if err := cbor.Unmarshal(data, &m); err != nil {
		return AuthorizedKeyCredential{}, fmt.Errorf("authorized_key: not a CBOR map: %w", err)
	}
	str := func(k string, required bool) (string, error) {
		v, ok := m[k]
		if !ok {
			if required {
				return "", fmt.Errorf("authorized_key: missing %s", k)
			}
			return "", nil
		}
		s, ok := v.(string)
		if !ok {
			return "", fmt.Errorf("authorized_key: %s is not a text string", k)
		}
		return s, nil
	}
	var a AuthorizedKeyCredential
	var err error
	if a.PublicKey, err = str("public_key", true); err != nil {
		return a, err
	}
	if a.Username, err = str("username", true); err != nil {
		return a, err
	}
	if a.Role, err = str("role", true); err != nil {
		return a, err
	}
	if a.Comment, err = str("comment", false); err != nil {
		return a, err
	}
	if v, ok := m["create_account"]; ok {
		b, ok := v.(bool)
		if !ok {
			return a, errors.New("authorized_key: create_account is not a bool")
		}
		a.CreateAccount = b
	}
	return a, a.Validate()
}
