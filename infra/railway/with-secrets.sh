#!/bin/sh
# Start a command with its secrets from the service's 1Password Environment (Job-Engine standard).
#
#   ./with-secrets.sh <command> [args...]
#
# op run loads every variable in the 1Password Environment OP_ENVIRONMENT_ID, with the service account in
# OP_SERVICE_ACCOUNT_TOKEN, and starts <command> with them in its environment. A variable added to the Environment
# reaches the next start with no code change. op run also conceals those values in stdout/stderr, so flags and URLs
# stay in Railway and only secrets go in the Environment.
#
# The token is removed from <command>'s environment, so the app cannot use it to read the Environment again. There is
# no fallback to Railway variables: without the token or the Environment ID the service does not start, rather than
# quietly running on a plaintext copy left in Railway.
set -eu

[ "$#" -ge 1 ] || { echo "usage: $0 <command> [args...]" >&2; exit 2; }

: "${OP_SERVICE_ACCOUNT_TOKEN:?is not set; the 1Password service account token goes on the Railway service, sealed}"
: "${OP_ENVIRONMENT_ID:?is not set; the ID of the 1Password Environment for this service goes on the Railway service}"

exec op run --environment "$OP_ENVIRONMENT_ID" -- env -u OP_SERVICE_ACCOUNT_TOKEN "$@"
