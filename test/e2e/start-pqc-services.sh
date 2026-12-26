#!/usr/bin/env bash
# Copyright 2026 The Sigstore Authors.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

# Starts an OIDC provider, Fulcio and a timestamp authority for the TestPQC
# end-to-end tests. Run it from the root of the repository.

set -euo pipefail

FULCIO_VERSION="v1.10.2"
SCAFFOLDING_COMMIT="36f36e61c298af967b5be73271ff92b883978297"
TSA_VERSION=$(go list -m -f '{{.Version}}' github.com/sigstore/timestamp-authority/v2)

dir=$(mktemp -d)
export GOBIN="${dir}/bin"
echo "Writing binaries, keys and logs to ${dir}"

wait_for() {
  curl --silent --show-error --fail --output /dev/null --retry 30 --retry-delay 1 --retry-connrefused "$1"
}

# The mock OIDC provider always listens on port 8080
git clone --quiet https://github.com/sigstore/scaffolding.git "${dir}/scaffolding"
git -C "${dir}/scaffolding" checkout --quiet "${SCAFFOLDING_COMMIT}"
(cd "${dir}/scaffolding/actions/setup-sigstore-env/fakeoidc" && GOWORK=off go build -o "${GOBIN}/fakeoidc" .)
nohup "${GOBIN}/fakeoidc" > "${dir}/fakeoidc.log" 2>&1 &
wait_for http://localhost:8080/.well-known/openid-configuration

go install "github.com/sigstore/fulcio@${FULCIO_VERSION}"
cat > "${dir}/fulcio-config.json" <<EOF
{
  "OIDCIssuers": {
    "http://localhost:8080": {
      "IssuerURL": "http://localhost:8080",
      "ClientID": "sigstore",
      "Type": "email"
    }
  }
}
EOF
nohup "${GOBIN}/fulcio" serve \
  --ca ephemeralca --experimental-enable-pqc \
  --config-path "${dir}/fulcio-config.json" \
  --port 5555 --grpc-port 5554 --metrics-port 2113 > "${dir}/fulcio.log" 2>&1 &
wait_for http://localhost:5555/api/v2/trustBundle

# The in-memory signer doesn't support ML-DSA, so use a key file
go run ./test/e2e/tsa-certs -key "${dir}/tsa-key.pem" -chain "${dir}/tsa-chain.pem" -password e2e
go install "github.com/sigstore/timestamp-authority/v2/cmd/timestamp-server@${TSA_VERSION}"
nohup "${GOBIN}/timestamp-server" serve \
  --port 3004 --disable-ntp-monitoring --experimental-enable-pqc \
  --timestamp-signer file --file-signer-key-path "${dir}/tsa-key.pem" --file-signer-passwd e2e \
  --certificate-chain-path "${dir}/tsa-chain.pem" > "${dir}/tsa.log" 2>&1 &
wait_for http://localhost:3004/api/v1/timestamp/certchain
