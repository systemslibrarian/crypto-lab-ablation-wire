import starter from '../python/starters/who_reads_the_message.py?raw';
import solution from '../python/solutions/who_reads_the_message.py?raw';
import { mountScenarioPanel } from './challenge/panel';
import './challenge/colours.css';
import { createWhoReadsTheMessageGame } from './challenge/who-reads-the-message';

/** Called by web/index.html when the console is up and the WebAssembly module is loaded. */
export function mountAblationWireChallenge(panel: HTMLElement): void {
  mountScenarioPanel(panel, {
    lab: 'ablation-wire',
    level: 'Intermediate',
    goal: 'Predict which named adversary reads a message when some layers of a secure channel are switched off.',
    intro:
      'The console above changes one channel at a time. Here every game has eight channels, each with its own set of missing layers and with one adversary who tries to read the first message. A missing layer helps some adversaries and not others, and some layers never help. You write the rule for each adversary, and then the lab sends both messages through every channel with its real code.',
    rules:
      'Every game has 8 new cases, two for each adversary. Three to five of the adversaries read the message. There are 182 possible lists of answers and all are equally likely, so guessing wins about 1 game in 182. You win a game when all 8 predictions are right. An exception, a wrong return type or a timeout stops the run as an error, and an error is never counted as a win.',
    exercise: {
      id: 'who-reads-the-message',
      label: 'Who reads the message?',
      description:
        'Two people send each other two messages through a channel that is built from layers. In every case some layers are off, and one adversary, A1 to A4, tries to read the first message. Your program must decide for each case whether the adversary succeeds.',
      inputHint: 'Return a list of 8 answers, in the order of "cases": True if the adversary reads the first message, False if not.',
      apiHint:
        'def predict(scenario) -> list[bool]. Call scenario.info() with nothing between the parentheses. It returns a dictionary with "cases", a list of 8 cases. Each case is a dictionary with "adversary" ("A1", "A2", "A3" or "A4"), "kem" ("x25519" or "xwing"), and six values that are True or False: "key_agreement", "authenticate", "aead", "transport", "ratchet" and "nonce_reuse".',
      explanation:
        'The success rate is the percentage of fresh games for which all your predictions were right. The result is about which layer stops which adversary in this model. It is not a security proof for the channel, and it says nothing about when a quantum computer may exist.',
      card: {
        construction:
          'With "key_agreement", the KEM named in "kem" makes a fresh session key. Without it, the session key comes from a fixed secret that everybody knows, and "kem" is not used. "authenticate" means that the sender checks the identity key of the receiver. "aead" means that the messages are encrypted. "transport" puts marker bytes, the length and padding around each message. "ratchet" gives every message its own key and deletes the old one. "nonce_reuse" means that both messages use the same nonce.',
        game: 'A1 only watches the wire. A2 can also answer in the receiver’s place, with an identity key of its own. A3 watches, and later steals the message key that is in use for the second message. A4 watches, and later has a quantum computer that breaks X25519 but not ML-KEM-768. All four know how the transport framing works. They also know the text of the second message, because it is a routine report.',
        budget: 'Reading the scenario is free, and you may do it up to 8 times. You get one list of answers per game.',
        predict:
          'Suppose that only the ratchet is off, and nothing else is wrong. Before you run anything, decide which of the four adversaries can read the first message.',
        notes: [
          '"xwing" is X25519 and ML-KEM-768 together. An attacker must break both.',
          'A2, A3 and A4 can do everything that A1 can do.',
          'A5, the side-channel observer in the table above, does not take part.',
          'In every game, three to five of the eight adversaries read the message.',
          'Nobody has the quantum computer of A4. For A4 the lab’s threat table gives the answer. All other attacks are really tried.',
        ],
        links: [
          { href: 'https://doi.org/10.62056/a3qj89n4e', label: 'The X-Wing paper, 2024' },
          { href: 'https://doi.org/10.1145/1180405.1180435', label: 'Recovering two messages under one keystream, 2006' },
        ],
      },
      starter,
      solution,
      solutionTitle: 'First the wire, then the adversary',
      prediction: 'Every fresh game is won: 100% success.',
      solutionExplanation:
        'The program first asks whether the bytes on the wire are enough. They are enough if nothing is encrypted, if the session key comes from the fixed secret, or if the nonce and the key both repeat. Then every adversary reads the message, whatever else is on. The transport layer is not in this rule, because it has no key. A repeated nonce alone is harmless here, because the ratchet changes the key. If the wire is not enough, each adversary needs its own gap: A2 needs a sender who does not check the identity key, A3 needs a missing ratchet, and A4 needs X25519 alone. A1 has nothing more to try. A program that believes in the transport layer is wrong in every game here.',
      createGame: () => createWhoReadsTheMessageGame(),
    },
    returnShape:
      'In this lab, <code>predict(scenario)</code> returns a list of 8 answers, for example <code>return [True, False, False, True, False, True, False, False]</code>.',
    classroom: {
      steps: [
        'Run the starter without changing it. Take one game and build two of its cases in the console above, in Explore mode.',
        'Make a table with one row for each layer and one column for each adversary. Mark where a missing layer lets the adversary read the message.',
        'Finish the program and compare your measured success with your prediction.',
        'Change the solution so that a repeated nonce always counts as a break. Find a case that it gets wrong and say what the ratchet did.',
        'One layer has an empty row in your table. Say what it does change on the wire, and why people may still trust it too much.',
      ],
      handIn: 'Hand in your program, your table, the exported results and your answers to the last two steps.',
    },
  });
}
