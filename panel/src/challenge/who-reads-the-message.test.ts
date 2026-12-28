import { existsSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { beforeAll, describe, expect, it } from 'vitest';

import fixture from '../../python/fixtures/channels.json';
import { ADVERSARIES, createWhoReadsTheMessageGame, drawCases, readCase, runCase, type Case, type Lab } from './who-reads-the-message';

/** Channels with answers worked out by hand. The Python kit reproduces the same file. */
const byHand = fixture.cases as { why: string; case: Case; answer: boolean }[];

/** The lab's real module, the same file that the page loads. CODETALKER_PKG names another place. */
const pkg = resolve(process.env.CODETALKER_PKG ?? '../web/pkg');
let lab: Lab;
beforeAll(async () => {
  const wasm = resolve(pkg, 'codetalker_wasm_bg.wasm');
  // A test that skips itself when the module is missing would pass without testing anything.
  if (!existsSync(wasm)) throw new Error(`${wasm} is missing. Build it first: wasm-pack build codetalker-wasm --target web --release --out-dir ../web/pkg`);
  const module = await import(/* @vite-ignore */ pathToFileURL(resolve(pkg, 'codetalker_wasm.js')).href) as Lab & {
    initSync(options: { module: Uint8Array }): unknown;
  };
  module.initSync({ module: readFileSync(wasm) });
  lab = module;
});

/** A student's program, written again here from the rules of the game. */
const judge = (cases: readonly Case[], transportHides = false): boolean[] =>
  cases.map((one) => {
    const watching = !one.key_agreement || !one.aead || (one.nonce_reuse && !one.ratchet);
    if (watching) return !(transportHides && one.transport);
    return { A1: false, A2: !one.authenticate, A3: !one.ratchet, A4: one.kem === 'x25519' }[one.adversary];
  });

describe('Who reads the message Challenge', () => {
  it('reproduces every channel that was worked out by hand, with the real module', async () => {
    expect(byHand).toHaveLength(14);
    for (const { why, case: one, answer } of byHand) {
      expect((await runCase(one, lab)).answer, why).toBe(answer);
      expect(readCase(one).right, why).toBe(answer);
    }
    expect(judge(byHand.map((one) => one.case))).toEqual(byHand.map((one) => one.answer));
  });

  it('gives the program the channels, and nothing about the outcome', async () => {
    const cases = drawCases();
    expect(await createWhoReadsTheMessageGame(cases, lab).oracles.info!(null)).toEqual({ cases });
  });

  it('is won in fresh games by one rule for each adversary, and never when the transport layer hides the message', async () => {
    for (let trial = 0; trial < 5; trial += 1) {
      const cases = drawCases();
      const game = createWhoReadsTheMessageGame(cases, lab);
      expect(await game.finish(game.parseResult(judge(cases)))).toMatchObject({ won: true, title: 'All 8 predictions are right' });
      const careless = createWhoReadsTheMessageGame(cases, lab);
      const lost = await careless.finish(careless.parseResult(judge(cases, true)));
      expect(lost.won).toBe(false);
      expect(lost.detail).toMatch(/^Your program predicted that the adversary cannot read it\. (Nothing was encrypted|Without key agreement|The nonce and the key)/);
    }
  }, 60_000);

  it('agrees with the paper answer in every channel that can be built', async () => {
    let channels = 0;
    for (const adversary of ['A1', 'A2', 'A3', 'A4'] as const) {
      for (const kem of ['x25519', 'xwing'] as const) {
        for (let bits = 0; bits < 64; bits += 1) {
          const on = (place: number): boolean => Boolean((bits >> place) & 1);
          const one: Case = {
            adversary, kem, key_agreement: on(0), authenticate: on(1), aead: on(2), transport: on(3), ratchet: on(4), nonce_reuse: on(5),
          };
          expect((await runCase(one, lab)).answer, JSON.stringify(one)).toBe(readCase(one).right);
          channels += 1;
        }
      }
    }
    expect(channels).toBe(512);
  }, 120_000);

  it('draws only allowed games, and all eight careless rules fail every time', () => {
    for (let draw = 0; draw < 500; draw += 1) {
      const cases = drawCases();
      expect(cases.map((one) => one.adversary).sort()).toEqual([...ADVERSARIES]);
      const reading = cases.map(readCase);
      const right = reading.map((one) => one.right);
      expect(judge(cases)).toEqual(right);
      const readers = right.filter(Boolean).length;
      expect(readers).toBeGreaterThanOrEqual(3);
      expect(readers).toBeLessThanOrEqual(5);
      expect(cases.some((one) => one.nonce_reuse && !one.aead)).toBe(false);
      const names = Object.keys(reading[0]!.careless) as (keyof (typeof reading)[0]['careless'])[];
      expect(names).toHaveLength(8);
      for (const name of names) expect(reading.map((one) => one.careless[name]), name).not.toEqual(right);
    }
  }, 60_000);

  it('refuses answers that are not True or False', () => {
    const game = createWhoReadsTheMessageGame(drawCases(), lab);
    expect(() => game.parseResult([true])).toThrow('must return exactly 8 predictions, one for each case, but the list has 1');
    expect(() => game.parseResult([1, ...Array<boolean>(7).fill(true)])).toThrow('Item 0 of your list is not True or False');
  });
});
