# ML-DSA Key and Certificate Verification Example

This example verifies v2.0 bundles from [sigstore-go-pqc-signing](../sigstore-go-pqc-signing/README.md) with `KeyVerifier` and `PKIVerifier` from `pkg/verify`. It prints the verification result as JSON.

## Verify with a key

```bash
go run ./examples/sigstore-go-pqc-verification -pub-key pubkey.pem bundle.json artifact
```

To also require a signed timestamp, pass a trusted root that contains the timestamp authority:

```bash
go run ./examples/sigstore-go-pqc-verification -pub-key pubkey.pem \
  -require-timestamp -trusted-root trusted_root.json bundle.json artifact
```

## Verify with a certificate

The trusted root must contain the certificate authority and the timestamp authority:

```bash
go run ./examples/sigstore-go-pqc-verification -trusted-root trusted_root.json \
  -expected-issuer http://localhost:8080 -expected-identity foo@bar.com bundle.json artifact
```

If the bundle contains an in-toto statement, pass the artifact that the statement is about.
