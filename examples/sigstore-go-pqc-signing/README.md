# ML-DSA Key and Certificate Signing Example

This example signs an artifact with an ML-DSA key and writes a v2.0 bundle that has no transparency log entry. It uses two functions from `pkg/sign`:

- `KeyBundle` signs with a key that verifiers already trust. Signed timestamps are optional.
- `PKIBundle` gets a certificate for the key from Fulcio and requires a signed timestamp.

To log signatures instead, see [sigstore-go-transparent-signing](../sigstore-go-transparent-signing/README.md).

## Sign with a key

Generate an ML-DSA-44 key, sign, and write the public key for the verifier:

```bash
go run ./examples/sigstore-go-pqc-signing -pub-key-out pubkey.pem -out bundle.json artifact
```

The generated private key is discarded. To sign with your own ML-DSA-44, ML-DSA-65 or ML-DSA-87 key, pass `-key` with a PKCS #8 PEM file that contains only the key's seed.

Add `-tsa-url` to include a signed timestamp.

## Sign with a certificate

Fulcio and the timestamp authority must both use ML-DSA for their whole certificate chain. To start local ones, along with an OIDC provider, run `./test/e2e/start-pqc-services.sh`. Then sign:

```bash
go run ./examples/sigstore-go-pqc-signing \
  -fulcio-url http://localhost:5555 \
  -id-token "$(curl -s 'http://localhost:8080/token?issuer=http://localhost:8080')" \
  -tsa-url http://localhost:3004/api/v1/timestamp \
  -out bundle.json artifact
```

Pass `-trusted-root` to verify the bundle before it is written. `pqcTrustedRoot` in [`test/e2e/pqc_test.go`](../../test/e2e/pqc_test.go) shows how to build a trusted root from the certificate chains that Fulcio and the timestamp authority serve.

Use [sigstore-go-pqc-verification](../sigstore-go-pqc-verification/README.md) to verify the bundle.
