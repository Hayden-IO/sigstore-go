// Copyright 2026 The Sigstore Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package sign

import (
	"encoding/json"
	"errors"
)

// The code in this file is copied from
// https://github.com/sigstore/sigstore/blob/v1.11.4/pkg/oauthflow/flow.go

// stringAsBool accepts email_verified as either a JSON boolean or a string.
type stringAsBool bool

func (sb *stringAsBool) UnmarshalJSON(b []byte) error {
	switch string(b) {
	case "true", `"true"`, "True", `"True"`:
		*sb = true
	case "false", `"false"`, "False", `"False"`:
		*sb = false
	default:
		return errors.New("invalid value for boolean")
	}
	return nil
}

type claims struct {
	Email    string       `json:"email"`
	Verified stringAsBool `json:"email_verified"` //nolint:tagliatelle // OIDC claim name
	Subject  string       `json:"sub"`
}

// subjectFromUnverifiedToken returns the verified email, or else the subject,
// from the claims of an OIDC identity token. It does not verify the token.
func subjectFromUnverifiedToken(tok []byte) (string, error) {
	var c claims
	if err := json.Unmarshal(tok, &c); err != nil {
		return "", err
	}

	if c.Email != "" {
		if !c.Verified {
			return "", errors.New("not verified by identity provider")
		}
		return c.Email, nil
	}

	if c.Subject == "" {
		return "", errors.New("no subject found in claims")
	}
	return c.Subject, nil
}
