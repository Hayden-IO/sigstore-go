# sigstore-go examples

These examples show how to use the library. They are not intended to be fully-
supported CLI tools, so stability is not guaranteed.

- [sigstore-go-signing](./sigstore-go-signing): a CLI for signing artifacts
- [sigstore-go-verification](./sigstore-go-verification/README.md): a CLI for verifying Sigstore bundles
- [sigstore-go-transparent-signing](./sigstore-go-transparent-signing/README.md): a CLI for signing artifacts with transparent signatures (v2 bundles)
- [sigstore-go-transparent-verification](./sigstore-go-transparent-verification/README.md): a CLI for verifying transparent signature v2 bundles
- [sigstore-go-pqc-signing](./sigstore-go-pqc-signing/README.md): a CLI for signing artifacts with an ML-DSA key or certificate, without a transparency log (v2 bundles)
- [sigstore-go-pqc-verification](./sigstore-go-pqc-verification/README.md): a CLI for verifying v2 bundles signed with an ML-DSA key or certificate
- [custom-certificate-validator](./custom-certificate-validator/README.md): a custom certificate validator
- [oci-image-verification](./oci-image-verification): a CLI for verifying OCI images
