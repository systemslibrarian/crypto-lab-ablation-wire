/**
 * One deliberate mistake per entry, in the code that decides who wins the Challenge.
 * check-challenge-mutations.mjs applies them one at a time and requires the named test to fail.
 */
import { fileURLToPath } from 'node:url';

export const sourceFile = 'src/challenge/who-reads-the-message.ts';
export const testFile = 'src/challenge';

// The copies stand outside the repository, so they are told where the lab's module is.
process.env.CODETALKER_PKG ??= fileURLToPath(new URL('../../web/pkg', import.meta.url));

const frame = 'src/challenge/scenario-game.ts';
const byHand = 'reproduces every channel that was worked out by hand, with the real module';

export const mutations = [
  // The win and lose check.
  { name: 'a game with a wrong prediction is won', owner: 'is won only when every prediction is right', file: frame,
    before: 'won: right === cases.length',
    after: 'won: right >= cases.length - 1' },
  { name: 'a wrong prediction counts as right', owner: 'is won only when every prediction is right', file: frame,
    before: 'prediction === answer,',
    after: 'prediction !== answer,' },
  // The lab's own outcome.
  { name: 'the nonce never repeats on the wire', owner: byHand,
    before: 'nonceReuse: one.nonce_reuse,',
    after: 'nonceReuse: false,' },
  { name: 'the sender always checks the identity key', owner: byHand,
    before: 'authenticate: one.authenticate,',
    after: 'authenticate: true,' },
  { name: 'a repeated nonce is fatal even when the key changes', owner: byHand,
    before: 'const sameStream = one.nonce_reuse && !one.ratchet;',
    after: 'const sameStream = one.nonce_reuse;' },
];
