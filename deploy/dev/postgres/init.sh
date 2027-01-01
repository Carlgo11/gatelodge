#!/usr/bin/env bash
# Roles and databases only. Tables belong to migrations.
set -euo pipefail
s=/run/secrets/sso
psql -v ON_ERROR_STOP=1 -U postgres \
  -v migrate="$(cat $s/iam-migrate)" -v runtime="$(cat $s/iam-runtime)" \
  -v operator="$(cat $s/iam-operator)" -v worker="$(cat $s/iam-worker)" -v hydra="$(cat $s/hydra)" <<'SQL'
CREATE ROLE iam_migrate LOGIN PASSWORD :'migrate';
CREATE ROLE iam_runtime LOGIN PASSWORD :'runtime';
CREATE ROLE iam_operator LOGIN PASSWORD :'operator';
CREATE ROLE iam_worker LOGIN PASSWORD :'worker';
CREATE ROLE hydra LOGIN PASSWORD :'hydra';
CREATE DATABASE iam OWNER iam_migrate;
CREATE DATABASE hydra OWNER hydra;
REVOKE ALL ON DATABASE iam, hydra, postgres, template1 FROM PUBLIC;
GRANT CONNECT ON DATABASE iam TO iam_runtime, iam_operator, iam_worker;
SQL
