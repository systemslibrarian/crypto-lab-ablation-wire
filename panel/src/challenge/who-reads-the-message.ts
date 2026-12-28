/**
 * Challenge game: say which adversaries read the message.
 *
 * Every game has eight channels with some layers switched off, and one named adversary, A1 to A4, for
 * each. The student predicts who reads the first message. Then the lab's own Rust code, compiled to
 * WebAssembly, sends both messages through every channel, and the adversary tries.
 */
import type { StudentGame } from 'crypto-lab-hidden-bit/experiments';

import { createScenarioGame, drawAnswers, pick, randomBelow, shuffled, yesOrNo, type Outcome } from './scenario-game';

export type Adversary = 'A1' | 'A2' | 'A3' | 'A4';
export const ADVERSARIES: readonly Adversary[] = ['A1', 'A1', 'A2', 'A2', 'A3', 'A3', 'A4', 'A4'];
export const CASES = ADVERSARIES.length;
/** At least this many adversaries read the message, and at least this many do not. */
export const LEAST = 3;

export interface Case {
  readonly adversary: Adversary;
  readonly key_agreement: boolean;
  /** Chosen on the page as "backend". It is only used when key agreement is on. */
  readonly kem: 'x25519' | 'xwing';
  readonly authenticate: boolean;
  readonly aead: boolean;
  readonly transport: boolean;
  readonly ratchet: boolean;
  readonly nonce_reuse: boolean;
}

export const rules = yesOrNo({
  exercise: 'who-reads-the-message',
  noun: 'case',
  shape: 'True if the adversary reads the first message, False if not.',
  yes: 'that the adversary reads the first message',
  no: 'that the adversary cannot read it',
});

/* ---------- On paper ---------- */

export interface Reading {
  readonly right: boolean;
  readonly careless: {
    readonly transportHidesTheMessage: boolean;
    readonly repeatedNonceIsAlwaysFatal: boolean;
    readonly repeatedNonceNeverMatters: boolean;
    readonly onlyTheOwnLayerCounts: boolean;
    readonly withoutAuthenticationEverybodyReads: boolean;
    readonly withoutRatchetEverybodyReads: boolean;
    readonly withX25519EverybodyReads: boolean;
    readonly encryptionAloneIsEnough: boolean;
  };
}

/** Think a case through on paper: the right answer, and eight careless ones. */
export function readCase(one: Case): Reading {
  const gaps: Record<Adversary, boolean> = {
    A1: false,
    A2: !one.authenticate,
    A3: !one.ratchet,
    A4: one.kem !== 'xwing',
  };
  const own = gaps[one.adversary];
  const sameStream = one.nonce_reuse && !one.ratchet;
  const watching = !one.key_agreement || !one.aead || sameStream;
  const right = watching || own;
  return {
    right,
    careless: {
      transportHidesTheMessage: (watching && !one.transport) || own,
      repeatedNonceIsAlwaysFatal: !one.key_agreement || !one.aead || one.nonce_reuse || own,
      repeatedNonceNeverMatters: !one.key_agreement || !one.aead || own,
      onlyTheOwnLayerCounts: one.adversary === 'A1' ? watching : own,
      withoutAuthenticationEverybodyReads: right || !one.authenticate,
      withoutRatchetEverybodyReads: right || !one.ratchet,
      withX25519EverybodyReads: right || one.kem !== 'xwing',
      encryptionAloneIsEnough: !one.aead || sameStream || own,
    },
  };
}

/* ---------- Drawing ---------- */

const chance = (part: number, whole: number): boolean => randomBelow(whole) < part;

function randomCase(adversary: Adversary): Case {
  const aead = chance(3, 4);
  return {
    adversary,
    key_agreement: chance(3, 4),
    kem: pick(['x25519', 'xwing'] as const),
    authenticate: chance(1, 2),
    aead,
    transport: chance(2, 3),
    ratchet: chance(1, 2),
    // A nonce belongs to encryption. Without encryption there is none that could repeat.
    nonce_reuse: aead && chance(1, 2),
  };
}

function caseWith(adversary: Adversary, answer: boolean): Case {
  let one = randomCase(adversary);
  while (readCase(one).right !== answer) one = randomCase(adversary);
  return one;
}

/** Draw the answers first, then channels that have them and in which every careless rule is wrong. */
export function drawCases(): Case[] {
  const answers = drawAnswers(CASES, LEAST);
  for (;;) {
    const cases = shuffled(ADVERSARIES).map((adversary, place) => caseWith(adversary, answers[place]!));
    for (let changes = 0; changes < 60; changes += 1) {
      const reading = cases.map(readCase);
      const names = Object.keys(reading[0]!.careless) as (keyof Reading['careless'])[];
      if (names.every((name) => reading.some((one) => one.careless[name] !== one.right))) return cases;
      const place = randomBelow(CASES); // change one channel and look again
      cases[place] = caseWith(cases[place]!.adversary, answers[place]!);
    }
  }
}

/* ---------- The lab's WebAssembly module ---------- */

interface Frame {
  readonly nonce: string;
  readonly messageKey: string;
  /** Without the tag, or the plain text when nothing was encrypted. */
  readonly ciphertext: string;
  readonly segments: readonly { readonly kind: string; readonly hex: string }[];
}

interface Transmission {
  readonly kem: string;
  readonly transcriptHash: string;
  readonly frames: readonly Frame[];
  readonly verdict: string;
  readonly recovered?: string | null;
  readonly adversaries: readonly { readonly id: string; readonly status: string; readonly because: string }[];
}

/** The two functions of `web/pkg/codetalker_wasm.js` that the game needs. */
export interface Lab {
  transmit(config: Record<string, string | boolean>): Transmission;
  two_time_pad(ct1: string, ct2: string, crib: string): { readonly recovered: string };
}

let loading: Promise<Lab> | undefined;

/** The page has already loaded this module. The same address gives the same copy, so nothing loads twice. */
export function loadLab(): Promise<Lab> {
  loading ??= (async () => {
    const address = new URL('pkg/codetalker_wasm.js', document.baseURI).href;
    const lab = await import(/* @vite-ignore */ address) as Lab & { default(): Promise<unknown> };
    await lab.default();
    return lab;
  })();
  return loading;
}

/* ---------- Running it ---------- */

const MESSAGE = 'The parcel is in locker 214 until Friday.';
const ROUTINE = 'Weather report number 12: cloudy, no wind';

const bytes = (hex: string): Uint8Array<ArrayBuffer> => Uint8Array.from(hex.match(/../g) ?? [], (pair) => parseInt(pair, 16));

/** A3 stole the key of the second message. Does it open the first one? */
async function stolenKeyOpensTheFirst({ frames, transcriptHash }: Transmission): Promise<boolean> {
  const [first, second] = [frames[0]!, frames[1]!];
  const key = await crypto.subtle.importKey('raw', bytes(second.messageKey), 'AES-GCM', false, ['decrypt']);
  const sealed = bytes(first.segments.filter(({ kind }) => kind === 'ciphertext' || kind === 'tag').map(({ hex }) => hex).join(''));
  try {
    const text = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: bytes(first.nonce), additionalData: bytes(transcriptHash) }, key, sealed);
    return new TextDecoder().decode(text) === MESSAGE;
  } catch {
    return false; // the tag did not fit
  }
}

const SAFE: Record<Adversary, string> = {
  A1: 'The observer saw only encrypted bytes, under a key that came from the key agreement.',
  A2: 'The sender expected another identity key and refused the attacker’s handshake.',
  A3: 'The ratchet had moved on, so the stolen key of the second message did not open the first one.',
  A4: 'Solving X25519 is not enough, because X-Wing also mixes in the secret of ML-KEM-768.',
};

export async function runCase(one: Case, given?: Lab): Promise<Outcome<boolean>> {
  const lab = given ?? await loadLab();
  const { adversary } = one;
  const sent = lab.transmit({
    plaintext: MESSAGE,
    secondMessage: ROUTINE,
    backend: one.kem,
    suite: 'aes', // Web Crypto can open AES-GCM for A3, but not ChaCha20-Poly1305
    keyAgreement: one.key_agreement,
    aead: one.aead,
    transport: one.transport,
    authenticate: one.authenticate,
    ratchet: one.ratchet,
    nonceReuse: one.nonce_reuse,
    adversaryKnowsTransport: true,
  });
  const listed = sent.adversaries.find(({ id }) => id === adversary);

  let answer = false;
  let why = SAFE[adversary];
  if (sent.verdict === 'Plaintext' && sent.recovered === MESSAGE) {
    answer = true;
    why = one.aead
      ? 'Without key agreement the session key comes from a fixed secret that the adversary has too.'
      : 'Nothing was encrypted, so the text was on the wire.';
  } else if (sent.verdict === 'KeystreamReuse') {
    // The known second message goes in as the crib, and the first message comes out.
    answer = lab.two_time_pad(sent.frames[0]!.ciphertext, sent.frames[1]!.ciphertext, ROUTINE).recovered === MESSAGE;
    why = 'The nonce and the key were both used twice, so the known second message uncovered the first one.';
  } else if (adversary === 'A2' && sent.verdict === 'MachineInTheMiddle' && sent.recovered === MESSAGE) {
    answer = true;
    why = 'Nobody checked the identity key, so the attacker completed the handshake in the receiver’s place.';
  } else if (adversary === 'A3' && await stolenKeyOpensTheFirst(sent)) {
    answer = true;
    why = 'Without the ratchet one key covers both messages, so the key that was stolen later opened the first one.';
  } else if (adversary === 'A4' && listed?.status === 'exposed') {
    // Nobody can run this attack, so the lab's own threat table decides.
    answer = true;
    why = 'X25519 stood alone, so a quantum computer gets the session key from the recorded handshake.';
  }

  // The lab also says in words who is exposed. If that differs from the attempt, something has changed.
  if (listed?.status !== (answer ? 'exposed' : 'defended')) {
    throw new Error(`The lab lists ${adversary} as ${listed?.status}, but the attempt showed something else. Run again.`);
  }
  return { answer, why, evidence: { kem_in_force: sent.kem, lab_verdict: sent.verdict, lab_status: listed.status } };
}

/** One fresh game for the browser Challenge. */
export function createWhoReadsTheMessageGame(cases: readonly Case[] = drawCases(), given?: Lab): StudentGame<boolean[]> {
  return createScenarioGame(rules, {
    info: { cases: cases.map((one) => ({ ...one })) },
    names: cases.map((_, place) => `case ${place + 1}`),
    run: async () => {
      const lab = given ?? await loadLab();
      const outcomes: Outcome<boolean>[] = [];
      for (const one of cases) outcomes.push(await runCase(one, lab));
      return outcomes;
    },
  });
}
