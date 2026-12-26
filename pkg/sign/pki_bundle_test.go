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
	"context"
	"crypto/ecdsa"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/x509"
	"net/http"
	"testing"
	"time"

	"github.com/sigstore/sigstore-go/internal/pqc"
	"github.com/sigstore/sigstore-go/internal/pqctest"
	verifyBundle "github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/testing/ca"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// testCA issues certificates for ML-DSA keys. As a CertificateProvider it
// returns only the leaf, and as a CertificateChainProvider it adds its
// intermediate.
type testCA struct {
	root            *x509.Certificate
	intermediate    *x509.Certificate
	intermediateKey *ecdsa.PrivateKey
}

func newTestCA(t *testing.T) *testCA {
	t.Helper()
	root, rootKey, err := ca.GenerateRootCa()
	require.NoError(t, err)
	intermediate, intermediateKey, err := ca.GenerateFulcioIntermediate(root, rootKey)
	require.NoError(t, err)
	return &testCA{root: root, intermediate: intermediate, intermediateKey: intermediateKey}
}

func (c *testCA) GetCertificate(_ context.Context, keypair Keypair, _ *CertificateProviderOptions) ([]byte, error) {
	leaf, err := ca.GenerateLeafCert("foo@example.com", "issuer", time.Now(), keypair.(*MLDSAKeypair).privKey, c.intermediate, c.intermediateKey)
	if err != nil {
		return nil, err
	}
	return leaf.Raw, nil
}

func (c *testCA) GetCertificateChain(ctx context.Context, keypair Keypair, opts *CertificateProviderOptions) ([][]byte, error) {
	leaf, err := c.GetCertificate(ctx, keypair, opts)
	if err != nil {
		return nil, err
	}
	return [][]byte{leaf, c.intermediate.Raw}, nil
}

type errorCertificateProvider struct{}

func (*errorCertificateProvider) GetCertificate(context.Context, Keypair, *CertificateProviderOptions) ([]byte, error) {
	return nil, assert.AnError
}

func TestPKIBundle(t *testing.T) {
	testCA := newTestCA(t)
	tsa := NewTimestampAuthority(&TimestampAuthorityOptions{Transport: &mockTSAClient{}})
	artifact := &PlainData{Data: []byte("hello world")}
	envelope := &DSSEData{Data: []byte(`{"_type":"https://in-toto.io/Statement/v1"}`), PayloadType: "application/vnd.in-toto+json"}

	for _, params := range mldsaParams {
		for _, tc := range []struct {
			name              string
			content           Content
			opts              PKIBundleOptions
			wantIntermediates int
		}{
			{"certificate", artifact, PKIBundleOptions{CertificateProvider: testCA}, 0},
			{"certificate chain", artifact, PKIBundleOptions{CertificateChainProvider: testCA}, 1},
			{"both providers", artifact, PKIBundleOptions{CertificateProvider: &errorCertificateProvider{}, CertificateChainProvider: testCA}, 1},
			{"DSSE", envelope, PKIBundleOptions{CertificateProvider: testCA}, 0},
		} {
			t.Run(params.String()+" "+tc.name, func(t *testing.T) {
				keypair := newTestMLDSAKeypair(t, params)
				tc.opts.TimestampAuthorities = []*TimestampAuthority{tsa, tsa}
				b, err := PKIBundle(tc.content, keypair, tc.opts)
				require.NoError(t, err)

				bv2, err := verifyBundle.NewBundleV2(b)
				require.NoError(t, err)
				leaf, intermediates, err := bv2.Certificate()
				require.NoError(t, err)
				assert.Len(t, intermediates, tc.wantIntermediates)
				signature, err := bv2.Signature()
				require.NoError(t, err)
				digest := sha256.Sum256(tc.content.PreAuthEncoding())
				assert.NoError(t, pqc.VerifySignature(leaf.PublicKey, pqc.SignedMessage(digest), signature))
				timestamps, err := bv2.Timestamps()
				require.NoError(t, err)
				assert.Len(t, timestamps, 2)
				assert.Equal(t, tc.content == envelope, bv2.HasEnvelope())
			})
		}
	}
}

func TestPKIBundle_Errors(t *testing.T) {
	content := &PlainData{Data: []byte("hello world")}
	keypair := newTestMLDSAKeypair(t, mldsa.MLDSA65())
	classicalKeypair, err := NewEphemeralKeypair(nil)
	require.NoError(t, err)
	testCA := newTestCA(t)
	chain, err := testCA.GetCertificateChain(context.Background(), keypair, nil)
	require.NoError(t, err)
	chainProvider := func(chain ...[]byte) PKIBundleOptions {
		return PKIBundleOptions{CertificateChainProvider: &mockCertificateChainProvider{chain: chain}}
	}

	tsa := []*TimestampAuthority{NewTimestampAuthority(&TimestampAuthorityOptions{Transport: &mockTSAClient{}})}
	failingTSA := []*TimestampAuthority{NewTimestampAuthority(&TimestampAuthorityOptions{Transport: &failFirstTSA{}})}

	for _, tc := range []struct {
		name    string
		content Content
		keypair Keypair
		tsas    []*TimestampAuthority
		opts    PKIBundleOptions
		want    string
	}{
		{"nil content", nil, keypair, tsa, chainProvider(chain...), "content must not be nil"},
		{"empty DSSE data", &DSSEData{}, keypair, tsa, chainProvider(chain...), "DSSEData must have non-empty data"},
		{"nil keypair", content, nil, tsa, chainProvider(chain...), "keypair must not be nil"},
		{"classical keypair", content, classicalKeypair, tsa, chainProvider(chain...), "must be an ML-DSA public key"},
		{"keypair that hashes the message", content, &prehashingKeypair{keypair}, tsa, chainProvider(chain...), "signature that does not verify"},
		{"no certificate provider", content, keypair, tsa, PKIBundleOptions{}, "certificate provider is required"},
		{"no TSA", content, keypair, nil, chainProvider(chain...), "at least one timestamp authority is required"},
		{"TSA error", content, keypair, failingTSA, chainProvider(chain...), "timestamp authority returned 500"},
		{"CA error", content, keypair, tsa, PKIBundleOptions{CertificateProvider: &errorCertificateProvider{}}, assert.AnError.Error()},
		{"Fulcio without an identity token", content, keypair, tsa, PKIBundleOptions{CertificateProvider: NewFulcio(&FulcioOptions{})}, "requires IDToken to be set"},
		{"certificate for a different key", content, newTestMLDSAKeypair(t, mldsa.MLDSA65()), tsa, chainProvider(chain...), "issued for a different key"},
		{"invalid certificate", content, keypair, tsa, chainProvider([]byte("invalid")), "parsing certificate"},
		{"empty chain", content, keypair, tsa, chainProvider(), "returned no certificates"},
		{"chain with a root", content, keypair, tsa, chainProvider(append(chain, testCA.root.Raw)...), "must not contain a self-signed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.opts.TimestampAuthorities = tc.tsas
			b, err := PKIBundle(tc.content, tc.keypair, tc.opts)
			assert.ErrorContains(t, err, tc.want)
			assert.Nil(t, b)
		})
	}
}

// mldsaCA is a CertificateProvider backed by a certificate authority that uses
// only ML-DSA.
type mldsaCA struct {
	t *testing.T
	*pqctest.CA
}

func (c *mldsaCA) GetCertificate(_ context.Context, keypair Keypair, _ *CertificateProviderOptions) ([]byte, error) {
	return c.Issue(c.t, keypair.GetPublicKey(), nil).Raw, nil
}

func (c *mldsaCA) GetCertificateChain(ctx context.Context, keypair Keypair, opts *CertificateProviderOptions) ([][]byte, error) {
	leaf, err := c.GetCertificate(ctx, keypair, opts)
	return [][]byte{leaf, c.Intermediates[0].Raw}, err
}

func TestPKIBundle_TrustedRoot(t *testing.T) {
	provider := &mldsaCA{t, pqctest.NewCA(t)}
	tsa := pqctest.NewTSA(t, "https://tsa.example.com")
	untrustedTSA := pqctest.NewTSA(t, "https://untrusted.example.com")
	client := func(transport http.RoundTripper) *TimestampAuthority {
		return NewTimestampAuthority(&TimestampAuthorityOptions{Transport: transport})
	}
	trusted := func(ca *root.FulcioCertificateAuthority) root.TrustedMaterial {
		tr, err := root.NewTrustedRoot(root.TrustedRootMediaType01, []root.CertificateAuthority{ca}, nil,
			[]root.TimestampingAuthority{&tsa.SigstoreTimestampingAuthority}, nil)
		require.NoError(t, err)
		return tr
	}
	fullCA := &root.FulcioCertificateAuthority{Root: provider.Root, Intermediates: provider.Intermediates, ValidityPeriodStart: provider.Root.NotBefore}
	rootOnly := &root.FulcioCertificateAuthority{Root: provider.Root, ValidityPeriodStart: provider.Root.NotBefore}
	otherCA := pqctest.NewCA(t)
	otherCA.ValidityPeriodStart = otherCA.Root.NotBefore

	for _, tc := range []struct {
		name    string
		opts    PKIBundleOptions
		wantErr string
	}{
		{"certificate", PKIBundleOptions{CertificateProvider: provider, TrustedRoot: trusted(fullCA)}, ""},
		{"certificate chain", PKIBundleOptions{CertificateChainProvider: provider, TrustedRoot: trusted(rootOnly)}, ""},
		{"certificate without its intermediate", PKIBundleOptions{CertificateProvider: provider, TrustedRoot: trusted(rootOnly)}, "failed to verify leaf certificate"},
		{"untrusted CA", PKIBundleOptions{CertificateProvider: provider, TrustedRoot: trusted(&otherCA.FulcioCertificateAuthority)}, "failed to verify leaf certificate"},
		{"untrusted TSA", PKIBundleOptions{
			CertificateProvider:  provider,
			TrustedRoot:          trusted(fullCA),
			TimestampAuthorities: []*TimestampAuthority{client(tsa), client(untrustedTSA)},
		}, "threshold not met"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.opts.TimestampAuthorities == nil {
				tc.opts.TimestampAuthorities = []*TimestampAuthority{client(tsa)}
			}
			for _, content := range []Content{
				&PlainData{Data: []byte("hello world")},
				&DSSEData{Data: []byte(`{"_type":"https://in-toto.io/Statement/v1"}`), PayloadType: "application/vnd.in-toto+json"},
			} {
				b, err := PKIBundle(content, newTestMLDSAKeypair(t, mldsa.MLDSA65()), tc.opts)
				if tc.wantErr != "" {
					assert.ErrorContains(t, err, tc.wantErr)
					assert.Nil(t, b)
					continue
				}
				require.NoError(t, err)
				assert.NotNil(t, b)
			}
		})
	}
}
