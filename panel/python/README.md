# Ablation Wire Python kit

This kit plays the same game as the
[Challenge on the page](https://systemslibrarian.github.io/crypto-lab-ablation-wire/#challenge),
on your own computer. You need Python 3.10 or newer. There is nothing to install.

## Start here

1. Open `starters/who_reads_the_message.py` and read it. It prints the layers of each case.
2. Run it. It says that nobody can read anything, so it wins no games yet.

   ```sh
   python3 run_game.py starters/who_reads_the_message.py
   ```

3. Finish the rule for each adversary, so that your program names exactly those that read the message.

On Windows, type `py` instead of `python3`.

## The exercise

Two people send each other two messages through a channel that is built from layers. In every case some
layers are switched off, and one adversary tries to read the first message. Every game has eight cases.
Which adversaries read it?

`scenario.info()` returns a dictionary with one entry, `cases`, a list of eight cases. Each case is a
dictionary:

| Name | Value |
| --- | --- |
| `adversary` | `"A1"`, `"A2"`, `"A3"` or `"A4"` |
| `key_agreement` | `True` if a KEM makes a fresh session key. `False`: the session key comes from a fixed secret that everybody knows. |
| `kem` | `"x25519"` or `"xwing"` (X25519 and ML-KEM-768 together): the KEM that is used if key agreement is on |
| `authenticate` | `True` if the sender checks the identity key of the receiver |
| `aead` | `True` if the messages are encrypted |
| `transport` | `True` if every message gets a frame of marker bytes, its length and padding |
| `ratchet` | `True` if every message gets its own key, and the old key is deleted |
| `nonce_reuse` | `True` if both messages use the same nonce |

The four adversaries:

- `A1` watches the wire. It records every byte.
- `A2` can also change what is on the wire. It can answer in the receiver's place, with an identity key of its own.
- `A3` watches the wire, and later steals the message key that is in use for the second message.
- `A4` watches the wire, and later has a quantum computer. That computer breaks X25519, but not ML-KEM-768.

All four know how the transport frame is made. All four know the text of the second message, because it is a
routine report.

`predict(scenario)` must return a list of eight answers, in the same order as `cases`: `True` if the
adversary reads the first message, `False` if not.

You win a game when all eight answers are right. Every game has two cases for each adversary. Between three
and five of the eight read the message. Guessing wins about 1 game in 182. You may call `scenario.info()` up
to 8 times per game.

`run_game.py` prints what happened in each game, then your success rate with a 95% interval.
Add `--trials 20` to play more games.

As on the page, your program runs in its own Python process and gets only the methods of the scenario. The
keys stay in the other process, and the adversaries try only after your answer is in. Your program may use 4
seconds for each game. An error, a broken rule or more time than that ends the whole run, and the stopped
game is not a win and not a loss.

## Differences from the page

Python has no X25519, no ML-KEM, no AES and no ML-DSA of its own, so this kit uses small stand-ins:

- Diffie-Hellman in a group with a 24-bit prime takes the place of X25519. It is so small that A4 really
  solves the discrete logarithm. On the page nobody has a quantum computer, so there the lab's own threat
  table gives the answer for A4.
- A small lattice KEM takes the place of ML-KEM-768.
- A key stream from SHAKE256 with an HMAC tag takes the place of AES-256-GCM.
- Schnorr signatures take the place of ML-DSA-65.

None of these would be safe in real use. The layers and the attacks are the same, and so are the right
answers.

## What is in the kit

- `starters/`: the program for you to finish.
- `solutions/`: a worked answer. Try it yourself first.
- `oracle.py`: the channel and the four adversaries.
- `run_game.py`: plays the games and counts the wins.
- `labkit/`: the frame of the game, the separate process and small helper functions. You do not need to
  read it.
- `tests/` and `fixtures/`: checks for the kit itself. Run them with
  `python3 -m unittest discover -s tests`.

This is a teaching program and nobody has audited it. Do not use it to protect real messages. Real systems
should use a maintained and reviewed library.
