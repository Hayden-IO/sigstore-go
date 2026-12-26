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

package main

import (
	"crypto"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"time"

	"github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/verify"
	"github.com/sigstore/sigstore/pkg/cryptoutils"
	"github.com/sigstore/sigstore/pkg/signature"
)

var (
	trustedRootPath  = flag.String("trusted-root", "", "Path to a trusted_root.json file. Required unless --pub-key is set without --require-timestamp")
	pubKeyPath       = flag.String("pub-key", "", "Path to a trusted ML-DSA public key (PEM). Verifies a bundle signed with only a key")
	requireTimestamp = flag.Bool("require-timestamp", false, "With --pub-key, require a signed timestamp in the bundle")
	expectedIssuer   = flag.String("expected-issuer", "", "Expected OIDC issuer in the signing certificate (required unless --pub-key is set)")
	expectedIdentity = flag.String("expected-identity", "", "Expected identity in the signing certificate (required unless --pub-key is set)")
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	flag.Parse()

	if flag.NArg() != 2 {
		fmt.Fprintf(os.Stderr, "Usage: %s [OPTIONS] BUNDLE_FILE ARTIFACT_FILE\n", os.Args[0])
		flag.PrintDefaults()
		return errors.New("expected BUNDLE_FILE and ARTIFACT_FILE arguments")
	}

	b, err := bundle.LoadJSONFromPathV2(flag.Arg(0))
	if err != nil {
		return fmt.Errorf("failed to load bundle: %w", err)
	}
	artifact, err := os.Open(flag.Arg(1))
	if err != nil {
		return fmt.Errorf("failed to open artifact: %w", err)
	}
	defer artifact.Close()

	var trusted root.TrustedMaterialCollection
	if *trustedRootPath != "" {
		trustedRoot, err := root.NewTrustedRootFromPath(*trustedRootPath)
		if err != nil {
			return fmt.Errorf("failed to load trusted root: %w", err)
		}
		trusted = append(trusted, trustedRoot)
	}

	var result *verify.IdentityVerificationResult
	if *pubKeyPath != "" {
		result, err = verifyWithKey(b, verify.WithArtifact(artifact), trusted)
	} else {
		result, err = verifyWithCertificate(b, verify.WithArtifact(artifact), trusted)
	}
	if err != nil {
		return fmt.Errorf("verification failed: %w", err)
	}

	resultJSON, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, "Verified successfully!")
	fmt.Println(string(resultJSON))
	return nil
}

func verifyWithKey(b *bundle.BundleV2, artifact verify.ArtifactPolicyOption, trusted root.TrustedMaterialCollection) (*verify.IdentityVerificationResult, error) {
	pubKeyPEM, err := os.ReadFile(*pubKeyPath)
	if err != nil {
		return nil, err
	}
	pubKey, err := cryptoutils.UnmarshalPEMToPublicKey(pubKeyPEM)
	if err != nil {
		return nil, err
	}
	keyVerifier, err := signature.LoadVerifier(pubKey, crypto.Hash(0))
	if err != nil {
		return nil, err
	}
	// The zero times mean that the key is always valid. Set them to limit when
	// the key is trusted, and use --require-timestamp to have them checked.
	trusted = append(trusted, root.NewTrustedPublicKeyVerifiers(
		root.NewExpiringKey(keyVerifier, time.Time{}, time.Time{})))

	timeOption := verify.WithKeyNoObserverTimestamps()
	if *requireTimestamp {
		timeOption = verify.WithKeySignedTimestamps(1)
	}
	verifier, err := verify.NewKeyVerifier(trusted, timeOption)
	if err != nil {
		return nil, err
	}
	return verifier.Verify(b, verify.NewPolicy(artifact, verify.WithKey()))
}

func verifyWithCertificate(b *bundle.BundleV2, artifact verify.ArtifactPolicyOption, trusted root.TrustedMaterialCollection) (*verify.IdentityVerificationResult, error) {
	if len(trusted) == 0 {
		return nil, errors.New("--trusted-root is required to verify a certificate")
	}
	identity, err := verify.NewShortCertificateIdentity(*expectedIssuer, "", *expectedIdentity, "")
	if err != nil {
		return nil, err
	}
	verifier, err := verify.NewPKIVerifier(trusted)
	if err != nil {
		return nil, err
	}
	return verifier.Verify(b, verify.NewPolicy(artifact, verify.WithCertificateIdentity(identity)))
}
