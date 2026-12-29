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
	"testing"

	"github.com/stretchr/testify/assert"
)

func Test_subjectFromUnverifiedToken(t *testing.T) {
	tests := []struct {
		name    string
		claims  string
		want    string
		wantErr string
	}{
		{"verified email", `{"email":"a@example.com","email_verified":true,"sub":"subject"}`, "a@example.com", ""},
		{"verified email as string", `{"email":"a@example.com","email_verified":"true"}`, "a@example.com", ""},
		{"unverified email", `{"email":"a@example.com","email_verified":false,"sub":"subject"}`, "", "not verified by identity provider"},
		{"email without email_verified", `{"email":"a@example.com","sub":"subject"}`, "", "not verified by identity provider"},
		{"invalid email_verified", `{"email":"a@example.com","email_verified":"foo"}`, "", "invalid value for boolean"},
		{"subject", `{"sub":"subject"}`, "subject", ""},
		{"no email or subject", `{}`, "", "no subject found in claims"},
		{"not JSON", `token`, "", "invalid character"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := subjectFromUnverifiedToken([]byte(tt.claims))
			assert.Equal(t, tt.want, got)
			if tt.wantErr != "" {
				assert.ErrorContains(t, err, tt.wantErr)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}
