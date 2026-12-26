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
	"bytes"
	"crypto"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"time"

	bundleV2 "github.com/sigstore/protobuf-specs/gen/pb-go/bundle/v2"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/sign"
	"github.com/sigstore/sigstore/pkg/signature"
	"google.golang.org/protobuf/encoding/protojson"
)

var (
	keyPath         = flag.String("key", "", "Path to an ML-DSA private key (PKCS #8 PEM, seed only). A new ML-DSA-44 key is generated if unset")
	pubKeyOut       = flag.String("pub-key-out", "", "Path to write the PEM public key to")
	fulcioURL       = flag.String("fulcio-url", "", "URL of a Fulcio instance that issues ML-DSA certificates. Signs with a certificate instead of only a key")
	idToken         = flag.String("id-token", "", "OIDC token to send to Fulcio")
	tsaURL          = flag.String("tsa-url", "", "URL of an ML-DSA timestamp authority, including the path. Required with --fulcio-url")
	trustedRootPath = flag.String("trusted-root", "", "Path to a trusted_root.json file to verify the bundle with before writing it")
	inToto          = flag.Bool("in-toto", false, "Content to sign is an in-toto statement")
	bundleOutPath   = flag.String("out", "bundle.json", "Path to write the v2.0 bundle JSON")
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	flag.Parse()

	if flag.NArg() != 1 {
		fmt.Fprintf(os.Stderr, "Usage: %s [OPTIONS] FILE_TO_SIGN\n", os.Args[0])
		flag.PrintDefaults()
		return errors.New("expected one FILE_TO_SIGN argument")
	}

	data, err := os.ReadFile(flag.Arg(0))
	if err != nil {
		return fmt.Errorf("failed to read artifact: %w", err)
	}
	var content sign.Content = &sign.PlainData{DataReader: bytes.NewReader(data)}
	if *inToto {
		content = &sign.DSSEData{Data: data, PayloadType: "application/vnd.in-toto+json"}
	}

	keypair, err := loadKeypair()
	if err != nil {
		return err
	}
	if *pubKeyOut != "" {
		pubKeyPEM, err := keypair.GetPublicKeyPem()
		if err != nil {
			return fmt.Errorf("failed to encode public key: %w", err)
		}
		if err := os.WriteFile(*pubKeyOut, []byte(pubKeyPEM), 0600); err != nil {
			return fmt.Errorf("failed to write public key: %w", err)
		}
	}

	var tsas []*sign.TimestampAuthority
	if *tsaURL != "" {
		tsas = append(tsas, sign.NewTimestampAuthority(&sign.TimestampAuthorityOptions{URL: *tsaURL}))
	}

	var trustedRoot root.TrustedMaterial
	if *trustedRootPath != "" {
		trustedRoot, err = root.NewTrustedRootFromPath(*trustedRootPath)
		if err != nil {
			return fmt.Errorf("failed to load trusted root: %w", err)
		}
	}

	var bundle *bundleV2.Bundle
	if *fulcioURL != "" {
		bundle, err = sign.PKIBundle(content, keypair, sign.PKIBundleOptions{
			CertificateProvider:        sign.NewFulcio(&sign.FulcioOptions{BaseURL: *fulcioURL}),
			CertificateProviderOptions: &sign.CertificateProviderOptions{IDToken: *idToken},
			TimestampAuthorities:       tsas,
			TrustedRoot:                trustedRoot,
		})
	} else {
		if trustedRoot != nil {
			// Trusted roots don't hold managed keys, so add the key to verify with
			verifier, err := signature.LoadVerifier(keypair.GetPublicKey(), crypto.Hash(0))
			if err != nil {
				return fmt.Errorf("failed to load public key: %w", err)
			}
			trustedRoot = root.TrustedMaterialCollection{
				trustedRoot,
				root.NewTrustedPublicKeyVerifiers(root.NewExpiringKey(verifier, time.Time{}, time.Time{})),
			}
		}
		bundle, err = sign.KeyBundle(content, keypair, sign.KeyBundleOptions{
			TimestampAuthorities: tsas,
			TrustedRoot:          trustedRoot,
		})
	}
	if err != nil {
		return fmt.Errorf("failed to sign: %w", err)
	}

	bundleJSON, err := protojson.Marshal(bundle)
	if err != nil {
		return fmt.Errorf("failed to marshal bundle to JSON: %w", err)
	}
	if err := os.WriteFile(*bundleOutPath, append(bundleJSON, '\n'), 0600); err != nil {
		return fmt.Errorf("failed to write bundle: %w", err)
	}
	fmt.Fprintf(os.Stderr, "Wrote bundle to %s\n", *bundleOutPath)
	return nil
}

func loadKeypair() (*sign.MLDSAKeypair, error) {
	if *keyPath == "" {
		return sign.NewMLDSAKeypair()
	}
	keyPEM, err := os.ReadFile(*keyPath)
	if err != nil {
		return nil, fmt.Errorf("failed to read private key: %w", err)
	}
	block, _ := pem.Decode(keyPEM)
	if block == nil {
		return nil, errors.New("private key is not PEM encoded")
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse private key: %w", err)
	}
	mldsaKey, ok := key.(*mldsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("private key is a %T, not an ML-DSA key", key)
	}
	return sign.NewMLDSAKeypairFromPrivateKey(mldsaKey)
}
