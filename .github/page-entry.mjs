// The page's script, published as assets/index-<hash>.js.
//
// web/index.html holds the console's whole program in one <script type="module">.
// That is the source, and it stays there: open the file, and everything the page
// does is in it. The published site carries the same program as one file with a
// name made from its contents, as every other lab in the Crypto Lab does. A name
// that changes with the contents says which build a reader has, and the hub
// records a lab's Challenge by it.
//
// Nothing is bundled, minified or added. `split` moves the text of that script
// into web/assets/ and leaves a <script src> in its place. An import() resolves
// against the file it stands in, so "./pkg/..." becomes "../pkg/..."; that is the
// only edit, and `join` undoes both.
//
//   node .github/page-entry.mjs split    the published form (build-panel.sh runs it)
//   node .github/page-entry.mjs join     back to the source, before a commit
//   node .github/page-entry.mjs check    the published form is whole

import { createHash } from "node:crypto";
import { mkdir, readFile, readdir, rm, writeFile } from "node:fs/promises";
import { join as at } from "node:path";
import { fileURLToPath } from "node:url";

const OPEN = '<script type="module">';
const CLOSE = "</script>";
const TAG = /<script type="module" src="\.\/(assets\/index-[0-9a-f]{12}\.js)"><\/script>/g;

const nameOf = (code) =>
  `assets/index-${createHash("sha256").update(code).digest("hex").slice(0, 12)}.js`;

/** Every relative import() of the script must start with `from`; give it `to`. */
function repoint(code, from, to) {
  const all = [...code.matchAll(/\bimport\s*\(\s*(["'`])([^"'`]*)\1/g)].map((m) => m[2]);
  const calls = [...code.matchAll(/\bimport\s*\(/g)].length;
  if (all.length === 0) throw new Error("the page's script imports nothing, so this is not the page's script");
  if (all.length !== calls) throw new Error("an import() without a plain string cannot be moved safely");
  if (/^\s*(import|export)\s*["'{*\w]/m.test(code) || /\bimport\.meta\b/.test(code)) {
    throw new Error("only import(\"./...\") is supported: a static import, an export or import.meta would change its meaning");
  }
  const odd = all.find((path) => !path.startsWith(from) || path.startsWith(from + from));
  if (odd !== undefined) throw new Error(`import("${odd}") does not start with ${from}`);
  return code.replace(/(\bimport\s*\(\s*["'`])([^"'`]*)/g, (_, head, path) => head + to + path.slice(from.length));
}

/** The source page -> { html, name, code }. */
export function split(source) {
  const parts = source.split(OPEN);
  if (parts.length !== 2) throw new Error(`expected one ${OPEN} in the page, found ${parts.length - 1}`);
  const end = parts[1].indexOf(CLOSE);
  if (end < 0) throw new Error("the page's script is not closed");
  const code = repoint(parts[1].slice(0, end), "./", "../");
  const name = nameOf(code);
  const html = `${parts[0]}<script type="module" src="./${name}">${parts[1].slice(end)}`;
  if (join(html, code) !== source) throw new Error("the published form does not lead back to the source");
  return { html, name, code };
}

/** The file that the published page loads, or null for the source page. */
export function entryOf(html) {
  const tags = [...html.matchAll(TAG)];
  if (tags.length > 1) throw new Error("the page loads more than one entry script");
  if (tags.length === 1 && html.includes(OPEN)) throw new Error("the page has an entry script and a script of its own");
  return tags.length ? tags[0][1] : null;
}

/** The published page and its script -> the source page. */
export function join(html, code) {
  const name = entryOf(html);
  if (name === null) throw new Error("the page does not load an entry script");
  if (nameOf(code) !== name) throw new Error(`${name} does not hold the contents that its name was made from`);
  const [before, after] = html.split(`<script type="module" src="./${name}">`);
  return before + OPEN + repoint(code, "../", "./") + after;
}

async function main(command) {
  const site = fileURLToPath(new URL("../web/", import.meta.url));
  const page = at(site, "index.html");
  const html = await readFile(page, "utf8");
  const name = entryOf(html);
  const code = name && await readFile(at(site, name), "utf8");

  if (command === "check") {
    if (!name) throw new Error("web/index.html is the source page -- run .github/build-panel.sh first");
    join(html, code);
    const others = (await readdir(at(site, "assets"))).filter((file) => `assets/${file}` !== name);
    if (others.length) throw new Error("web/assets/ also holds " + others.join(", "));
    console.log(name);
    return;
  }
  // Running the build twice must not lose the source, so start from it each time.
  const source = name ? join(html, code) : html;
  if (command === "join") {
    await writeFile(page, source);
    await rm(at(site, "assets"), { recursive: true, force: true });
    console.log("web/index.html is the source page again");
  } else if (command === "split") {
    const made = split(source);
    await rm(at(site, "assets"), { recursive: true, force: true });
    await mkdir(at(site, "assets"));
    await writeFile(at(site, made.name), made.code);
    await writeFile(page, made.html);
    console.log(`The page's script is web/${made.name}, and web/index.html loads it.`);
    console.log("Before a commit, put the source page back: node .github/page-entry.mjs join");
  } else {
    throw new Error("usage: node .github/page-entry.mjs split | join | check");
  }
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  await main(process.argv[2]).catch((error) => {
    console.error("page-entry: " + error.message);
    process.exitCode = 1;
  });
}
