#!/usr/bin/env bash
set -euo pipefail

# Run after building the four plugins. Pass the two base tarballs to test a
# local beta.12 build, or omit both to install the published release.
if [[ $# != 0 && $# != 2 ]]; then
  echo "Usage: bash $0 [better-auth.tgz better-auth-core.tgz]" >&2
  exit 1
fi

auth="1.8.0-beta.12"
core="1.8.0-beta.12"
if [[ $# == 2 ]]; then
  auth="file:$(realpath -e "$1")"
  core="file:$(realpath -e "$2")"
fi
root="$(git -C "$(dirname "${BASH_SOURCE[0]}")" rev-parse --show-toplevel)"
fixture="$(mktemp -d)"
trap 'rm -rf -- "$fixture"' EXIT

cd "$root"
pnpm --filter @better-auth/oidc4vci --filter @better-auth/haip \
  --filter @better-auth/oidc4vp --filter @better-auth/first-party-apps \
  pack --pack-destination "$fixture" --json > "$fixture/packed.json"

node --input-type=module - "$fixture" "$auth" "$core" <<'JS'
import { readFileSync, writeFileSync } from "node:fs";
import { basename, join } from "node:path";

const [dir, auth, core] = process.argv.slice(2);
const packed = JSON.parse(readFileSync(join(dir, "packed.json"), "utf8"));
const dependencies = {
  "better-auth": auth,
  "@better-auth/core": core,
  "@better-auth/oauth-provider": "1.8.0-beta.12",
  "@better-auth/utils": "0.5.1",
  jose: "6.2.3",
};
for (const { name, filename } of packed) {
  dependencies[name] = `file:./${basename(filename)}`;
}
writeFileSync(join(dir, "package.json"), JSON.stringify({
  private: true,
  dependencies,
}));
writeFileSync(join(dir, "pnpm-workspace.yaml"), JSON.stringify({
  overrides: { "better-auth": auth, "@better-auth/core": core },
}));
JS

cp packages/oidc4vci/test/packed-beta12.mjs "$fixture/"
pnpm --dir "$fixture" install --ignore-scripts --reporter=append-only
node "$fixture/packed-beta12.mjs"
