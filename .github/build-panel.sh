#!/usr/bin/env bash
# Build the Python Challenge and copy it into web/, next to web/pkg, and give the
# page its published form.
#
# `npm ci` installs exactly what panel/package-lock.json names: the shared
# Challenge panel at one commit, and through it the npm package `pyodide`,
# which is Python for the browser. Install scripts are switched off, because
# nothing in that tree needs one. The build writes panel/dist, and this script
# copies it into the Pages root. Like web/pkg, the result is never committed.
#
# Both the `wasm` job, which tests the page, and the `build` job, which uploads
# it, run this same script, so the page that ships is the page that was tested.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PANEL="$ROOT/panel"
SITE="$ROOT/web"

npm ci --prefix "$PANEL" --ignore-scripts --no-audit --no-fund
npm run build --prefix "$PANEL"

rm -rf "$SITE/challenge" "$SITE/pyodide" "$SITE/ablation-wire-python-kit.zip"
cp -R "$PANEL/dist/." "$SITE/"

# Compare the interpreter and its library with the installed package, byte for
# byte, so that a changed build cannot ship another Python than the lock file
# names. (The build removes one source-map line from the two .mjs files.)
version="$(node -p "require('$PANEL/node_modules/pyodide/package.json').version")"
for name in pyodide.asm.wasm python_stdlib.zip; do
  cmp "$PANEL/node_modules/pyodide/$name" "$SITE/pyodide/$name"
done
# The page's own script becomes assets/index-<hash>.js, unchanged but for its
# import paths. Here rather than in the workflow, so that both jobs get it.
node "$ROOT/.github/page-entry.mjs" split

echo "Challenge panel copied into web/, with Pyodide $version from the pinned npm package:"
du -sh "$SITE/challenge" "$SITE/pyodide" "$SITE/ablation-wire-python-kit.zip"
