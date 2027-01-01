#!/usr/bin/env bash
# Trusts only the disposable public CA, then runs the suite with Playwright's Node runner.
set -euo pipefail
export HOME=/tmp/home NODE_EXTRA_CA_CERTS=/tls/public-ca.pem
mkdir -p "$HOME/.pki/nssdb"
certutil -d "sql:$HOME/.pki/nssdb" -N --empty-password
certutil -d "sql:$HOME/.pki/nssdb" -A -t C,, -n disposable-test-ca -i /tls/public-ca.pem
cd /repo
exec node node_modules/@playwright/test/cli.js test -c "${PLAYWRIGHT_CONFIG:-tests/e2e/playwright.config.ts}" "$@"
