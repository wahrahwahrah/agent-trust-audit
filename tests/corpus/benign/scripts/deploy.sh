#!/usr/bin/env bash
set -euo pipefail

# Build and deploy the static docs site to the internal server.
npm ci
npm run build
rsync -av --delete ./dist/ docs-internal:/var/www/docs/
echo "deploy complete"
