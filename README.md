# Ablation Wire

The codetalker stack — the 1942 Navajo code-talker stack rebuilt on modern
primitives, with every layer independently switchable. The internal crates are
`codetalker-core` and `codetalker-wasm`, and they keep those names.

The point is not to build a secure channel. It is to let a reader turn layers
off and discover which one was actually load-bearing.

**It teaches people to ask what each protection contributes, and to test what happens when it disappears.**

## The claim this crate tests

| 1942 | here | module |
|---|---|---|
| pre-shared codebook | X-Wing KEM → HKDF-SHA256, two-party handshake | `kem`, `handshake`, `kdf` |
| homophonic substitution (A = ant / apple / axe) | AES-256-GCM or ChaCha20-Poly1305 | `aead` |
| rare unwritten language over open radio | padding + framing | `transport` |
| *(absent in 1942)* | peer authentication, transcript-bound | `identity`, `transcript` |
| *(absent in 1942)* | symmetric ratchet | `ratchet` |

Popular retellings credit the third layer. The historical record does not.
Joe Kieyoomia was a fluent Navajo speaker in Japanese custody, made to listen to
intercepts; he recognised his own language and could not read a word of it,
because the codebook was doing the work. See [SOURCES.md](SOURCES.md).

`tests/ablation.rs` encodes that as an assertion:
`kieyoomia_linguist_without_codebook_recovers_nothing`.

## The guided lab

The console opens on a five-experiment sequence rather than on thirty-two layer
combinations and no order to take them in. Each experiment states a starting
state, asks for a prediction, moves one named control, and then explains what
changed and which adversary it defeated or let in.

| # | experiment | change | result | concept |
|---|---|---|---|---|
| 1 | The fluent speaker | give the adversary a fluent speaker | metadata only, unchanged | recognising the language is not holding the codebook |
| 2 | Obscurity on its own | that same adversary, key agreement and AEAD off | full plaintext | a transformed wire is not a confidential one |
| 3 | A valid signature from the wrong peer | peer authentication off | delivered to the attacker | encryption without a pinned identity stops nobody active |
| 4 | One keystream, twice | ratchet already off, repeat the nonce | message 2 from a crib for message 1 | a repeated nonce bites only when the key repeats too |
| 5 | The ratchet earns its place | leave the nonce repeating, ratchet back on | metadata only | nonce uniqueness is a per-key requirement |

The sequence chains deliberately. Experiment 2 keeps the adversary experiment 1
handed a speaker to, so the reader watches the *same* adversary who got nothing a
moment ago read everything — which is a different lesson from watching a fresh
adversary succeed.

All of it lives in `lab.rs` rather than in the page, and that is the point. Every
experiment declares the outcome it expects before and after its change, and
`tests/ablation.rs` runs each one through the real channel and compares. A lesson
authored in HTML could promise a result the crate does not produce and nothing
would notice — in a demo whose whole argument is that the numbers come from the
crate, that would be the one panel on the screen that was merely asserted. The
same tests pin the switches each step names against the actual difference between
its two configurations, and require every prediction offered to be the right
answer somewhere.

The seven presets in the bar are the same data and are asserted the same way.
Any configuration is a link: the address bar carries the switches, the backend,
the AEAD suite, both messages and — in guided mode — the experiment and whether
its result is showing, so `#m=g&s=3&st=r` opens experiment 3 at its debrief.

## Challenge: Who reads the message?

The [Challenge panel](https://systemslibrarian.github.io/crypto-lab-ablation-wire/#challenge) lets students write and run Python in the page. It has one exercise, at intermediate level.

| The program receives | It must return |
| --- | --- |
| eight cases: the layers of a channel that are on or off, and one adversary, `A1` to `A4` | a list of eight answers, `True` if that adversary reads the first message |

A game is won only when all answers agree with the lab. The lab computes no outcome before it has the answers. It then sends both messages through every channel with `codetalker-core`, compiled to WebAssembly, and lets the adversary try. Only for `A4`, who needs a quantum computer, the threat table of the crate decides.

| Program | Predicted wins | Why |
| --- | --- | --- |
| The worked solution | every game | It asks first whether the bytes on the wire are enough, and then which gap each adversary needs. |
| The starter | none | It says that nobody reads anything, and in every game three to five adversaries do. |
| A program that trusts the transport layer | none | In every game an adversary reads a message although the framing is on. |
| The best guess without the facts | 1 in 182 | There are 182 possible lists of answers, and all are equally likely. |

The page counts wins over 10 to 20 fresh games and shows the success rate with a 95% interval. An exception, a wrong return type or a timeout stops the run as an error and is never counted as a win. The result is about this model. It is not a security proof for the channel.

The rules of the game are in `panel/src/challenge/who-reads-the-message.ts`. Python runs in the browser with Pyodide, which is served from this site and is loaded only after the first run.

**Python kit.** The panel links to `ablation-wire-python-kit.zip`, which plays the same game on your own computer. It needs Python 3.10 or newer and nothing else. Its source is in [`panel/python/`](panel/python/), with its own [README](panel/python/README.md).

**How it is built.** The source of the page is still one HTML file, and its script is not bundled. Only the panel has a JavaScript build: `.github/build-panel.sh` runs `npm ci` in `panel/`, builds the panel and copies the result into `web/`, next to the WebAssembly module. The same script then moves the page's own script into `web/assets/index-<hash>.js`, named after its contents. `.github/page-entry.mjs` does that. It changes only the import paths, and `node .github/page-entry.mjs join` puts the source page back before a commit. The lock file pins the shared panel to one commit and Pyodide to one version. None of the copied files is committed, and `check-artifact.sh` fails if one is missing. The npm packages in `panel/` are tools for the build. The page itself gets only the panel, the kit and Pyodide.

**How it is checked.** On every push:

- 12 unit tests run the rules against the real module, over fourteen channels worked out by hand and all 512 channels that can be built.
- 16 tests of the Python kit need only Python 3.10 or newer.
- `.github/checks/challenge.mjs` runs real Python in Chrome: the starter, a careless program, the solution, eight programs that break a rule, shared links, and a page that cannot load Python. It also checks that every link to the Challenge opens the full console, not the guided lab.

`npm run test:challenge-mutations` in `panel/` is run by hand. It makes 5 deliberate mistakes in the rules and requires a named test to fail for each. The record is `panel/mutation-evidence-challenge.json`.

## Teaching with it

[TEACHING.md](TEACHING.md) is the instructor package: three delivery formats (10,
30 and 60 minutes), learning objectives, the expected outcome for every preset, a
misconceptions table with the diagnostic question for each one, a no-spoilers
student worksheet with an observation sheet, a separate answer key, discussion
prompts on the limits of the analogy and on the historical framing, and a rubric
that grades the causal explanation rather than whether the learner found a switch
combination.

Two of its tables are asserted rather than written: the preset outcomes are
checked against `lab::SCENARIOS`, and every experiment and challenge is checked
to appear at all. A teaching guide that quietly disagrees with the demo is worse
than none, because the person it misleads is standing in front of a room.

The lab ends with two **transfer challenges** — a goal with no walkthrough,
scored by the crate condition by condition as the reader works. The second one
turns on a notion of *minimality* that is computed rather than asserted: every
switch left on has to be one whose removal changes the verdict. It is the
question that separates a learner who found a configuration that works from one
who understood why each part of it is there.

## Concepts at the point of use

Every switch carries a caption on one schema — what the layer's **job** is, which
**adversary** it answers, what its absence concretely **means**, the **1942**
analogue *and where that analogue stops*, and the **modern** protocol comparison.
Each one ends in a "show me" button that puts the console into the configuration
that demonstrates it.

That button is why the captions live in `explain.rs` and not in the page. A
caption declares the verdict its demonstration produces, and `tests/ablation.rs`
runs it. Two of those assertions are the ones worth having: the transport and
ratchet captions both claim their layer's absence moves *no* verdict, and a test
holds them to it — if either ever started changing the recovery, the captions
would be wrong and the demo would be teaching that every layer announces itself.
The ratchet caption is pinned harder still, because it is the one most likely to
overclaim: a test requires it to deny post-compromise security in as many words
and to distinguish itself from Signal's Double Ratchet.

The layers are deliberately **not** presented as a ladder. Transport
obfuscation, confidentiality, authentication, forward secrecy and post-quantum
resistance are not interchangeable quantities with one of them strongest, and a
reader who leaves believing they are ranked has learned something false from a
demo that switches them on and off in a single column.

Alongside them: a twelve-term glossary, reachable inline on hover *or keyboard
focus* — `:focus` and not `:focus-visible`, so a touch tap works too; a hexdump
legend where focusing a key isolates that field's bytes and says what the field
is for; and the handshake drawn as the sequence that actually ran, which redraws
the far end as the attacker when peer authentication is off. The transcript hash,
root key and per-frame message keys are still there, collapsed behind "inspect
internals" — they are evidence worth keeping and 64 hex characters apiece
competing with the lesson for a novice's attention.

## The handshake is real

`handshake` runs two parties exchanging two messages. Neither function generates
both keypairs — a single `agree()` playing both roles would be a simulation of a
handshake, and this crate's whole claim is that it does not simulate.

```text
Responder                                    Initiator
  (id_sk, id_pk) long-term
  (kem_sk, kem_pk) ephemeral
  sig = Sign(id_sk, H(hello context))
       -- ResponderHello{sig_suite, id_pk, kem_pk, sig} -->
                                  verify sig over H(hello context), pin id_pk
                                  (ss, ct) = Encap(kem_pk)
       <-------- InitiatorReply{ct} ----------
  ss = Decap(kem_sk, ct)

  root = HKDF(ss, "handshake" || H(full transcript))
```

The hello context covers the KEM, signature suite, responder identity key and
ephemeral KEM key. The responder signs that hash. The finalized transcript also
covers the signature and the initiator's KEM ciphertext. Its hash enters key
derivation and AEAD associated data.

## Layout

```
codetalker-core/
  src/kem.rs         every third-party KEM binding, isolated to one file
  src/handshake.rs   two-party handshake, transcript-bound
  src/identity.rs    Ed25519 peer authentication
  src/transcript.rs  length-prefixed transcript hashing
  src/ratchet.rs     symmetric ratchet (not a Double Ratchet -- see below)
  src/kdf.rs         HKDF-SHA256
  src/aead.rs        AES-256-GCM / ChaCha20-Poly1305
  src/transport.rs   L3 -- deliberately weak, see module docs
  src/session.rs     the ablation harness
  src/threat.rs      which adversary each configuration survives, with reasons
  src/lab.rs         the guided sequence and the presets, as data
  src/explain.rs     the captions: what each layer is for, and the glossary
TEACHING.md          instructor guide, student worksheet, answer key
  tests/kat.rs       published known-answer vectors
  tests/ablation.rs  one test per claim the demo makes in prose
  tests/properties.rs proptest coverage of the untrusted parser
fuzz/                cargo-fuzz targets: transport::deobfuscate, identity::verify
.github/checks/      the page driven in a real browser, in CI: console.mjs, a11y.mjs
                     plus links.mjs, and og.mjs which regenerates the social card
codetalker-wasm/     wasm-bindgen surface
web/index.html       the ablation console
web/pkg/             wasm-pack output, generated, not committed
panel/               the Python Challenge: its source, rules and take-home kit
.github/page-entry.mjs      the page's script, published as web/assets/index-<hash>.js
.github/check-artifact.sh   the Pages artifact resolves without reaching outside itself
```

## Features

| feature | KEM | signatures | notes |
|---|---|---|---|
| `classical` (default) | DHKEM(X25519), RFC 9180 §4.1 | Ed25519, RFC 8032 | not post-quantum; the pre-PQ baseline |
| `pq` | X-Wing (X25519 + ML-KEM-768) | ML-DSA-65, FIPS 204 | post-quantum on **both** halves |

Both halves matters. A hybrid KEM protects confidentiality against a future
quantum adversary — traffic recorded today stays sealed. It does nothing for
authentication, which is a *live* property: a forgery has to happen during the
handshake, not in twenty years. So `pq` with an Ed25519 signature would not be
wrong against adversary A4, but it would invite a reader to assume more than it
delivers. `Handshake::is_fully_pq()` reports the two separately, and the demo
shows them as separate badges rather than one undifferentiated "PQ".

The announced suite is absorbed into the transcript *before* it is signed, so
rewriting that one field to force a downgrade changes the hash and the
signature stops verifying. Algorithm agility without that binding is a
downgrade oracle, not a feature.

`libcrux` was chosen over RustCrypto's `ml-kem` deliberately. The latter ships
with an explicit warning that it has never been independently audited. libcrux
has no independent audit of its PQ implementations either, but the maintainers
have formally verified them using hax and F*, and it is the implementation
shipping in Firefox.

## Build

```sh
cargo test                                   # classical
cargo test --features pq                     # hybrid X-Wing
cargo deny check                             # supply chain
cargo +nightly fuzz run deobfuscate          # the framing parser
cargo +nightly fuzz run identity_verify --features pq   # the signature verifier
wasm-pack build codetalker-wasm --target web --release --out-dir ../web/pkg
.github/build-panel.sh                       # the Python Challenge and the published page, into web/
.github/check-artifact.sh                    # the Pages artifact resolves
node .github/checks/console.mjs              # drive the page in headless Chrome
node .github/checks/challenge.mjs            # run Python in the Challenge
node .github/checks/a11y.mjs                 # contrast, keyboard, zoom, screen reader
node .github/checks/links.mjs                # every internal link in the docs resolves
node .github/page-entry.mjs join             # the source page again, before a commit
cargo llvm-cov -p codetalker-core --no-default-features --features classical,pq \
  --summary-only                             # coverage; CI floors this at 80%
```

Note the `--out-dir`. The deploy publishes `web/`, so that is where the module
has to land; building into the default `codetalker-wasm/pkg` produces a module
the demo cannot reach. CI uses the same flag for the same reason.

The wasm build carries **two majors of `getrandom`**, and both are load-bearing.
0.2 backs `rand_core` 0.6's `OsRng`, the single entropy source everything funnels
through. 0.4 arrives with RustCrypto 0.11 — `crypto-common` 0.2 depends on it
unconditionally — and refuses to compile for `wasm32-unknown-unknown` without its
`wasm_js` feature, which cannot be requested from a transitive position. Hence the
aliased direct dependency in `codetalker-wasm/Cargo.toml` that exists only to
enable it. If a wasm build ever fails with "the wasm32/64-unknown-unknown are not
supported by default", that dependency is what went missing.

MSRV is 1.87 with `pq` enabled. It was 1.85, set because libcrux uses edition
2024, and moved on 2026-10-29 to take the fix for RUSTSEC-2026-0385: `ctutils`
0.4.2 generates masks and compares `u128` values in non-constant time, and the
only patched release, 0.4.4, requires rustc 1.87. Cargo refuses the upgrade
under the old floor rather than silently taking it, so the floor had to move
for the advisory to be cleared at all. The default feature set still builds on
considerably older toolchains.

`vendor/libcrux-platform-0.0.4` stays, and the reason is now measured rather
than assumed. That patch wraps three CPUID intrinsics in `unsafe` blocks, and
the note beside it read as though 1.85 were what demanded them. Removing it on
1.87 was tried in #26 and the MSRV job returned the same `E0133: call to unsafe
function __cpuid is unsafe and requires unsafe function or block`. The
intrinsics are unsafe to call in any modern rustc, so the patch is not a 1.85
artefact and raising the floor does not retire it. It can only go when upstream
ships a fixed release; 0.0.4 is still the newest on crates.io.

## Known-answer tests

Verified on every CI run, transcribed from the specifications rather than
generated by this crate:

- RFC 5869 test cases 1, 2 and 3 (HKDF-SHA256), PRK and OKM
- **RFC 7748 §5.2 and §6.1 (X25519)** — scalar multiplication and the published
  Diffie-Hellman exchange
- **RFC 8032 §7.1 (Ed25519)** — signatures reproduced byte for byte, and the
  published signatures verified
- RFC 8439 §2.8.2 (ChaCha20-Poly1305)
- NIST GCM test cases 13 and 14 (AES-256-GCM)
- **FIPS 203 (ML-KEM-768)** — 35 ACVP decapsulation vectors
- **FIPS 204 (ML-DSA-65)** — ACVP signature verification, valid *and*
  deliberately invalid cases, because a verifier that accepts everything passes
  a positive-only KAT perfectly
- Exhaustive single-bit tamper rejection across both AEAD suites

The X25519 and Ed25519 vectors close what was the widest gap in this file. The
crate's claim is "real primitives, no simulated math", and until they were
added the two primitives doing the actual key agreement and authentication in
the default build had no published-vector coverage at all — only the symmetric
ones did.

NIST ACVP vectors are **not** vendored; `.github/fetch-vectors.sh` retrieves
them and CI runs it. `tests/kat.rs` **fails loudly** when a file is absent
rather than skipping, because a silently skipped known-answer test reads as a
pass — and it also asserts a minimum number of vectors consumed, because a file
that parses but matches nothing reads as a pass too.

Note the file names in that script. ACVP publishes `prompt.json` (inputs, no
answers) alongside `internalProjection.json` (the answers). CI used to fetch
the former, so even once the file existed there was nothing in it to check
against.

## Honest limitations

**`transport` is deliberately trivial.** It pads and frames; it is not obfs4 and
does not try to be. A convincing obfuscator would undermine the thesis by making
the channel look safe when the layers beneath it are off. Do not lift this
module for anything.

**This is a symmetric ratchet, not a Double Ratchet.** There is no DH ratchet,
so it provides forward secrecy but *not* post-compromise security. Naming it
honestly matters more than naming it impressively.

**Constant-time behaviour does not survive WASM.** The browser JIT makes no
timing guarantees regardless of what this source says. A WASM build is
functionally real and side-channel-wise it is not. Adversary A5 in
[THREAT_MODEL.md](THREAT_MODEL.md) is explicitly out of scope.

**Secret independence is checked at the Rust source boundary, not in emitted
machine code.** The blocking `check-secret-independence` job uses a narrowly
vendored portable ML-KEM/X-Wing path to retain `libcrux-secrets` types through
randomness, private keys, shared secrets, hashing, serialization, composition,
and implicit rejection. Equivalence tests cover ML-KEM-512/768/1024 and X-Wing;
negative compiler controls require secret-dependent branches, indices, and raw
hash boundaries to be rejected. See
[the patch provenance and exact boundary](docs/secret-independence-patch.md).

This establishes that the checked Rust path obeys the configured type-level
information-flow discipline. It does not establish constant-time machine code,
audit the compiler, or change the WASM timing limitation above.

**The two-time-pad recovery is bounded by the crib.** `session::two_time_pad`
recovers exactly as far as the known plaintext reaches, and the test asserts
that bound rather than choosing convenient equal-length messages to hide it.
The demo shows the same bound, rendering the bytes the attack does not reach.

**A repeated nonce is only fatal when the key repeats too.** `nonce_reuse`
pins the nonce, but with the ratchet on every message is sealed under a fresh
key, so the keystreams never coincide and XORing the ciphertexts yields noise.
The harness used to score `nonce_reuse` alone as `KeystreamReuse`, promising a
recovery the arithmetic cannot deliver; it now requires `nonce_reuse &&
!ratchet`. `nonce_reuse_with_a_ratchet_yields_no_pad_at_all` holds that line.
This is the ratchet earning its place rather than decorating the stack.

**Switching key agreement off substitutes the KEM.** `session::establish`
ignores the selected backend when `key_agreement` is false and builds on
`StaticKem` instead, and `adversary` re-derives the message key from that fixed
secret rather than reading it off the frame. Scoring the attack with a key the
attacker was handed would be the simulation this crate exists to avoid.

**A valid signature is not an identity.** Without a pinned peer key, an
attacker's correctly-signed hello verifies fine. Pass `expected_identity`.

### The page is checked by running it

`.github/checks/` drives the built page in headless Chrome on every push:
`console.mjs` walks the whole guided lab, both transfer challenges, every
preset, every caption's "show me", link restoration in both modes and all 384
reachable configurations; `a11y.mjs` audits contrast over every text-bearing
element in both themes, operates the lab with no pointer, and checks 640/390/320
CSS px, the reduced-motion fallback and the screen-reader path.

This exists because the first manual pass of those checks found three defects and
**two of them had already shipped**: white on the accent measured 2.56:1 in the
dark theme on the primary action button, and the muted ink was hairline sub-AA in
both. The crate's tests could not see them and `check-artifact.sh` reads the page
without running it. A check that runs when someone remembers to run it is a check
that finds things once.

No Playwright, no Puppeteer. The harness serves `web/` itself and speaks CDP over
Node's global `WebSocket`; a repository that verifies its linter against a
recorded SHA has no business pulling a browser-automation dependency tree to test
one static page.

### One mistake, checked instead of remembered

Two sibling `<span>`s authored as separate fields are inline by default, so they
render as one word: `reply { ct }encapsulates a fresh shared secret`. It happened
twice here — in the handshake sequence and again, three commits later, in the
social card — both times from the same assumption, and both times it was caught
by someone looking at a render rather than by anything checking.

`RUN_TOGETHER` in the check harness looks for the signature: the last line of one
element's text ending exactly where the next element's first line begins, with no
whitespace authored between them. It measures the *text* through a `Range` rather
than the boxes, so a table cell whose padding separates the words is separated.
It runs over seven console states in `a11y.mjs`, and the card generator refuses
to write a PNG that trips it.

Where abutting is the intent — the byte grid, and the recovered plaintext running
into the blocks that mark where the crib ran out — the markup says so with
`data-joined="why"`. The reason belongs next to the thing it explains rather than
in a list of exceptions inside the checker.

## Verification status

Measured on rustc 1.97.1, aarch64-apple-darwin.

| | status |
|---|---|
| `default` (classical) | clean build, 0 warnings, **81/81 tests passing** |
| `--no-default-features --features pq` | **90/90** — the pure post-quantum build, including typed-path equivalence |
| `--no-default-features --features classical,pq` | **93/93**, both suites present, including typed-path equivalence |
| MSRV, rustc 1.87 | builds `classical,pq` clean |
| FIPS 203 vectors | 35 ML-KEM-768 decapsulation vectors verified |
| FIPS 204 vectors | ML-DSA-65 signature verification, valid and invalid cases |
| `cargo clippy --all-targets` | clean on every feature combination, and on `wasm32` |
| `cargo deny --all-features check` | advisories, bans, licenses, sources — all ok |
| Secret independence | blocking typed build, ML-KEM/X-Wing equivalence and implicit-rejection tests, plus positive/negative compiler controls |
| `cargo audit` | no vulnerabilities; one unmaintained transitive crate, below |
| `wasm-pack build` | 750 kB module, driven end to end across every ablation |
| Threat matrix | A1–A5 computed in `threat.rs`; every row of THREAT_MODEL.md asserted in `tests/ablation.rs` |
| Guided lab | 5 experiments and 7 presets in `lab.rs`; every declared outcome run through the real channel in `tests/ablation.rs` |
| Layer captions | 6 panels in `explain.rs`, each carrying the configuration that demonstrates it; every "show me" asserted to produce the verdict its caption claims |
| Transfer challenges | 2 goals in `lab.rs`, scored by the crate; each asserted solvable by its own solution *and* asserted to reject the near miss a reader would actually make |
| Teaching guide | [TEACHING.md](TEACHING.md)'s preset table asserted against `lab::SCENARIOS`; every experiment and challenge asserted present |
| Accessibility | **17 checks, in CI on every push** — WCAG AA contrast over every text-bearing element in both themes, the guided flow operable without a pointer, no horizontal scroll at 640/390/320 CSS px, a structured equivalent to the hexdump, every control named, and no two fields rendering as one word |
| Console, in a browser | **90 checks, in CI on every push** — the full five-experiment run, prediction scoring, link restore, the skip link, every preset, reset, every caption's "show me", the glossary, both handshake pictures, the hexdump keys, the four-beat indicator, the what-moved report, both transfer challenges scored condition by condition, and every one of 134 configurations round-tripped through its own link |
| Python Challenge | 12 unit tests against the real module, 16 tests of the kit, and a browser check with real Python, in CI on every push |
| Deployed demo | **384 configurations driven on the published artifact** — every backend × both suites × all 64 layer combinations, none throwing, no console errors |
| `check-artifact.sh` | every relative reference resolves inside `web/` |
| Documentation links | every relative path, self-referential Pages URL and own-repo blob URL in all 9 documents resolves, checked in CI |
| `cargo fuzz deobfuscate` | 45,027,157 executions, no crashes |
| `cargo fuzz identity_verify` | 577,993 classical + 608,145 with `pq`, no crashes |
| Scheduled fuzzing | nightly, 20 min per target, against a corpus cached between runs — demonstrated: the second run restored 169 seeds and libFuzzer reported them |
| Line coverage | **83.22%** (82.15% region, 75.23% function), floored at 80% in CI |
| Build provenance | the published wasm module is signed; `gh attestation verify` checks it |
| Module size | 750 kB — 750,170 bytes built on this toolchain, 751,482 bytes as published on 15 November 2026 — budgeted at 900 kB by `check-artifact.sh` |
| Actions pinned | every workflow action pinned to a commit SHA, Dependabot moves them |
| `forbid(unsafe_code)` | enforced by the compiler, not asserted in prose |
| RustCrypto 0.11 / dalek 3.0 | migrated; every published vector still reproduces byte for byte |

`cargo audit` reports `proc-macro-error2` as unmaintained (RUSTSEC-2026-0173).
It arrives through `hax-lib-macros` — part of the formal-verification toolchain
that is the reason for choosing libcrux in the first place — and is a
build-time proc-macro that contributes no code to the compiled artifact. Noted
rather than silenced, because the point of running the tool is to read what it
says.

Six things worth knowing about how this got here, because they were all
invisible until something actually ran:

**`--features pq` had never compiled.** `libcrux-kem` takes its RNG through
`rand_core` 0.10's `CryptoRng`; this crate is on 0.6, and the two traits are
unrelated. The old note blamed an outdated toolchain, which was wrong — a
current toolchain fails identically. `kem::os_rng` bridges the two. It was
`kem::libcrux_rng` until x25519-dalek 3.0 moved to `rand_core` 0.10 as well,
at which point the classical KEM needed the identical bridge and the name
stopped describing it.

**The ML-KEM known-answer test verified nothing.** It checked that a file
existed. Worse, CI fetched ACVP's `prompt.json`, which contains inputs and no
expected answers, so there was nothing in the file to check against even in
principle. It now parses `internalProjection.json` and compares real shared
secrets, and fails if it consumes fewer than 30 vectors — a KAT that silently
matches nothing is the same silent pass the loud panic exists to prevent.

**`cargo fuzz` could not have run.** `fuzz/` lived at `codetalker-core/fuzz/`
while both CI and this README invoked it from the repository root, where
cargo-fuzz looks for `./fuzz`. It has been moved to the root and declares its
own `[workspace]`.

**The published page had broken links, and the job meant to catch that was
looking elsewhere.** Pages serves `web/` as the site root, so the footer's
`../README.md` resolved above it and 404ed — while resolving fine in a local
editor preview, which is why it survived. A relative `./README.md` would have
been worse: `web/` has its own README about the directory, so the link would
have silently served the wrong document rather than failing. No favicon was
declared either, leaving a 404 in the console of a page whose argument is that
nothing on it is faked. Meanwhile the `wasm` job built into
`codetalker-wasm/pkg` while `deploy` built into `web/pkg`, so the job
responsible for the browser artifact was validating a build that lands where
the site never reads from. `check-artifact.sh` now resolves every relative
reference against `web/` and both jobs use the same `--out-dir`.

**The fuzzer was documented as covering the only untrusted parser, and there
were two.** `deobfuscate.rs` opened by describing itself that way. But
`handshake::initiate` hands `identity::verify` three slices lifted straight off
the wire -- the claimed identity key, the transcript hash, and the signature --
and they reach `VerifyingKey::from_bytes`, `MLDSA65VerificationKey::new` and
libcrux's ML-DSA verifier. That is the larger surface and the more critical one,
and nothing was fuzzing it. `identity_verify.rs` now does, in two modes: wholly
arbitrary slices, and a genuine key/message/signature triple with one field
mutated in place so lengths stay valid and the verifier reaches its arithmetic
rather than bailing at a length check.

Writing it reproduced the same failure in miniature. The target guarded its
Ed25519 arm with `#[cfg(feature = "classical")]`, but `feature` in a fuzz target
resolves against the *fuzz* crate, which had no such feature -- so the arm
compiled, ran, and did nothing. Only `unexpected_cfgs` caught it. The fuzz crate
now mirrors codetalker-core's feature names so the gate means what it reads as
meaning.

**The fuzzing depth was a sentence, not a fact.** `ci.yml` carried the comment
"Short run on every PR; the corpus grows via scheduled long runs" — and no
scheduled workflow existed anywhere in the repository. `/fuzz/corpus` is
gitignored besides, so nothing persisted between runs even in principle. Every
invocation started from an empty corpus and ran for sixty seconds. The figure in
the table above reads as accumulated depth and was nothing of the kind.

Coverage-guided fuzzing without an accumulating corpus is close to random
testing: the whole mechanism is that inputs reaching new edges get saved and
mutated further. So the sentence was made true rather than deleted —
`fuzz.yml` runs nightly, twenty minutes per target, restoring and saving the
corpus through a rolling cache key and minimising it with `cargo fuzz cmin`
before each save so it does not grow into replay. A fixed cache key would have
been the same bug in a new place: restored once, then frozen.

Demonstrated rather than assumed, by dispatching it twice: the first run started
from nothing and saved, the second restored that cache and entered with 169
seeds, with libFuzzer confirming `seed corpus: files: 169`. A workflow that has
never run is the same category of claim as the sentence it replaced.

## Documents

- [THREAT_MODEL.md](THREAT_MODEL.md) — adversaries A1–A5, and which configurations survive each
- [SECURITY.md](SECURITY.md) — why not to deploy this, and what does count as a vulnerability
- [SOURCES.md](SOURCES.md) — historical citations and specifications implemented

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **Original X-Wing hybrid KEM paper.** Manuel Barbosa, Deirdre Connolly, João Diogo Duarte, Aaron Kaiser, Peter Schwabe, Karolin Varner, Bas Westerbaan. X-Wing. IACR Communications in Cryptology, 2024. [doi:10.62056/a3qj89n4e](https://doi.org/10.62056/a3qj89n4e). Introduces the X25519 plus ML-KEM-768 hybrid that this lab offers for key encapsulation and proves it secure if either part is secure, which is why the recording adversary A4 must break both.
- **ML-KEM component.** National Institute of Standards and Technology (US). Module-lattice-based key-encapsulation mechanism standard. FIPS 203, National Institute of Standards and Technology (U.S.), 2024. [doi:10.6028/NIST.FIPS.203](https://doi.org/10.6028/NIST.FIPS.203). The standardized key-encapsulation construction.
- **ML-DSA component.** National Institute of Standards and Technology (US). Module-lattice-based digital signature standard. 2024. [doi:10.6028/NIST.FIPS.204](https://doi.org/10.6028/NIST.FIPS.204). The standardized digital-signature construction.
- **X25519 component.** A. Langley, M. Hamburg, S. Turner. Elliptic Curves for Security. RFC 7748, RFC Editor, 2016. [doi:10.17487/RFC7748](https://doi.org/10.17487/RFC7748). The elliptic-curve key-agreement function specification.
- **Ed25519 component.** S. Josefsson, I. Liusvaara. Edwards-Curve Digital Signature Algorithm (EdDSA). RFC 8032, RFC Editor, 2017. [doi:10.17487/RFC8032](https://doi.org/10.17487/RFC8032). The Edwards-curve digital-signature specification.
- **HKDF component.** Hugo Krawczyk, Pasi Eronen. HMAC-based Extract-and-Expand Key Derivation Function (HKDF). RFC 5869, 2010. [doi:10.17487/RFC5869](https://doi.org/10.17487/RFC5869). The extract-and-expand key-derivation specification.
- **ChaCha20-Poly1305 component.** Y. Nir, A. Langley. ChaCha20 and Poly1305 for IETF Protocols. RFC 8439, 2018. [doi:10.17487/RFC8439](https://doi.org/10.17487/RFC8439). The authenticated-encryption construction specification.
- **Two-time pad attack on keystream reuse.** Joshua Mason, Kathryn Watkins, Jason Eisner, Adam Stubblefield. A Natural Language Approach to Automated Cryptanalysis of Two-time Pads. Proceedings of the 13th ACM Conference on Computer and Communications Security (CCS), 2006. [doi:10.1145/1180405.1180435](https://doi.org/10.1145/1180405.1180435). Recovers messages sealed under one reused keystream with a language model and no known crib; the two-time pad in experiment 4 recovers only as far as its crib reaches.

<!-- END GENERATED FURTHER READING -->

The page and these lists share `web/src/reading.json` and `web/src/related.json`. Run `npm run reading:write` in `web/` (or `node web/scripts/reading-sync.mjs write` from the repository root) after editing either; artifact packaging checks `node web/scripts/reading-sync.mjs check`. [The verification record](web/docs/doi-verification.json) records bibliographic metadata and editions. Existing cryptographic code and dated research claims are unchanged.

## Related demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [Nonce Collision](https://systemslibrarian.github.io/crypto-lab-nonce-collision/)
- [DH MITM](https://systemslibrarian.github.io/crypto-lab-diffie-hellman-mitm/)
- [OTP Vault](https://systemslibrarian.github.io/crypto-lab-otp-vault/)
- [Hybrid Wire](https://systemslibrarian.github.io/crypto-lab-hybrid-wire/)
- [Harvest Vault](https://systemslibrarian.github.io/crypto-lab-harvest-vault/)
- [AKE Ladder](https://systemslibrarian.github.io/crypto-lab-ake-ladder/)

<!-- END GENERATED RELATED DEMOS -->
