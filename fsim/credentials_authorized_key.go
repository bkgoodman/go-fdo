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
	AdminReauth   bool // role admin only: using admin rights requires re-authentication (password)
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

// CBOR map keys of AuthorizedKeyCredential.
const (
	akPublicKey     = -1
	akUsername      = -2
	akRole          = -3
	akCreateAccount = -4
	akComment       = -5
	akAdminReauth   = -6
)

// legacyAuthorizedKeyNames are the text keys of the first draft (accepted when parsing only).
var legacyAuthorizedKeyNames = map[string]int{
	"public_key": akPublicKey, "username": akUsername, "role": akRole,
	"create_account": akCreateAccount, "comment": akComment, "admin_reauth": akAdminReauth,
}

// Marshal encodes the credential as the CBOR map AuthorizedKeyCredential (integer keys).
func (a AuthorizedKeyCredential) Marshal() ([]byte, error) {
	if err := a.Validate(); err != nil {
		return nil, err
	}
	m := map[int]any{akPublicKey: a.PublicKey, akUsername: a.Username, akRole: a.Role}
	if a.CreateAccount {
		m[akCreateAccount] = true
	}
	if a.Comment != "" {
		m[akComment] = a.Comment
	}
	if a.AdminReauth {
		m[akAdminReauth] = true
	}
	return cbor.Marshal(m)
}

// ParseAuthorizedKeyCredential decodes and validates authorized_key credential data. Maps with
// integer keys (the specified form) and, for devices talking to first-draft owners, text keys
// are accepted.
func ParseAuthorizedKeyCredential(data []byte) (AuthorizedKeyCredential, error) {
	m := map[int]any{}
	var im map[int]any
	if err := cbor.Unmarshal(data, &im); err == nil {
		m = im
	} else {
		var sm map[string]any
		if err2 := cbor.Unmarshal(data, &sm); err2 != nil {
			return AuthorizedKeyCredential{}, fmt.Errorf("authorized_key: not a CBOR map: %w", err)
		}
		for k, v := range sm {
			if ik, ok := legacyAuthorizedKeyNames[k]; ok {
				m[ik] = v
			}
		}
	}
	names := map[int]string{akPublicKey: "public_key", akUsername: "username", akRole: "role", akComment: "comment"}
	str := func(k int, required bool) (string, error) {
		v, ok := m[k]
		if !ok {
			if required {
				return "", fmt.Errorf("authorized_key: missing %s", names[k])
			}
			return "", nil
		}
		s, ok := v.(string)
		if !ok {
			return "", fmt.Errorf("authorized_key: %s is not a text string", names[k])
		}
		return s, nil
	}
	flag := func(k int, name string) (bool, error) {
		v, ok := m[k]
		if !ok {
			return false, nil
		}
		b, ok := v.(bool)
		if !ok {
			return false, fmt.Errorf("authorized_key: %s is not a bool", name)
		}
		return b, nil
	}
	var a AuthorizedKeyCredential
	var err error
	if a.PublicKey, err = str(akPublicKey, true); err != nil {
		return a, err
	}
	if a.Username, err = str(akUsername, true); err != nil {
		return a, err
	}
	if a.Role, err = str(akRole, true); err != nil {
		return a, err
	}
	if a.Comment, err = str(akComment, false); err != nil {
		return a, err
	}
	if a.CreateAccount, err = flag(akCreateAccount, "create_account"); err != nil {
		return a, err
	}
	if a.AdminReauth, err = flag(akAdminReauth, "admin_reauth"); err != nil {
		return a, err
	}
	return a, a.Validate()
}
