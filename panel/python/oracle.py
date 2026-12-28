"""The Ablation Wire game: eight channels with layers switched off, and one named adversary for each.

Two people send each other two messages through a channel that is built from layers: key agreement,
authenticated encryption (AEAD), transport framing, peer authentication and a ratchet. In every case some
layers are off, and one adversary, A1 to A4, tries to read the first message. Your job is to predict who
reads it.

This file is a separate Python version of the game on the page. The layers and the attacks are the same.
The building blocks are different, because Python has no X25519, no ML-KEM, no AES and no ML-DSA of its
own. The numbers are small, so that a game is fast and so that A4 can really solve a discrete logarithm.
"""

import hmac
import secrets
from hashlib import sha256, shake_256

from labkit.scenario import Game, Outcome, Round, draw_answers, shuffled, yes_or_no

EXERCISES = ("who-reads-the-message",)
CASES = 8
LEAST = 3  # at least this many adversaries read the message, and at least this many do not
ADVERSARIES = ["A1", "A1", "A2", "A2", "A3", "A3", "A4", "A4"]
MESSAGE = b"The parcel is in locker 214 until Friday."
ROUTINE = b"Weather report number 12: cloudy, no wind"  # every adversary knows this text

RULES = yes_or_no("case", "True if the adversary reads the first message, False if not.",
                  "that the adversary reads the first message", "that the adversary cannot read it")


def _hash(*parts):
    return sha256(b"".join(len(part).to_bytes(4, "big") + part for part in (str(part).encode() for part in parts))).digest()


def _xor(left, right):
    return bytes(a ^ b for a, b in zip(left, right))


# ---------- Diffie-Hellman and signatures in a very small group, in place of X25519 and ML-DSA ----------

P = 16776899  # (P - 1) / 2 is a prime too
G = 4
ORDER = (P - 1) // 2
STEP = 2897  # a little more than the square root of ORDER


def new_pair():
    private = secrets.randbelow(ORDER - 2) + 2
    return private, pow(G, private, P)


def solve_discrete_log(public):
    """Find the private number behind a public one. A quantum computer could do this for X25519."""
    small = {pow(G, number, P): number for number in range(STEP)}
    back = pow(G, -STEP, P)
    for giant in range(STEP):
        if public in small:
            return giant * STEP + small[public]
        public = public * back % P
    raise ValueError("this is not a public key of this group")


def sign(private, data):
    once, first = new_pair()
    return first, (once + int.from_bytes(_hash("sign", first, data), "big") * private) % ORDER


def signature_is_valid(public, data, signature):
    first, answer = signature
    return pow(G, answer, P) == first * pow(public, int.from_bytes(_hash("sign", first, data), "big"), P) % P


# ---------- A small lattice KEM, in place of ML-KEM-768 ----------
# Polynomials with N coefficients modulo Q, where x^N = -1. The same idea as ML-KEM, but much too small.

N, Q = 256, 3329


def _times(a, b):
    """Multiply through one big whole number. Every coefficient has 4 bytes, so nothing runs over."""
    big = [int.from_bytes(b"".join((x % Q).to_bytes(4, "little") for x in poly), "little") for poly in (a, b)]
    raw = (big[0] * big[1]).to_bytes(8 * N, "little")
    whole = [int.from_bytes(raw[4 * i:4 * i + 4], "little") for i in range(2 * N)]
    return [whole[i] - whole[i + N] for i in range(N)]


def _plus(*polys):
    return [sum(column) % Q for column in zip(*polys)]


def _small():
    return [secrets.randbelow(3) - 1 for _ in range(N)]


def lattice_pair():
    a, private = [secrets.randbelow(Q) for _ in range(N)], _small()
    return private, (a, _plus(_times(a, private), _small()))


def lattice_send(public):
    (a, b), bits, r = public, [secrets.randbelow(2) for _ in range(N)], _small()
    return _hash(bits), (_plus(_times(a, r), _small()), _plus(_times(b, r), _small(), [bit * (Q // 2) for bit in bits]))


def lattice_open(private, sealed):
    noisy = [v - w for v, w in zip(sealed[1], _times(sealed[0], private))]
    return _hash([int(Q // 4 < value % Q < 3 * Q // 4) for value in noisy])


# ---------- The handshake ----------

def kem_of(case):
    """Without key agreement, both sides use one fixed secret, whatever KEM was chosen."""
    return case["kem"] if case["key_agreement"] else "fixed"


FIXED_SECRET = bytes([0x2A]) * 32


def new_hello(kem, identity):
    """The first message of the receiver: public keys and a signature. The private keys stay behind."""
    dh_private, dh_public = new_pair()
    lattice_private, lattice_public = lattice_pair() if kem == "xwing" else (None, None)
    hello = {"identity": identity[1], "dh": dh_public, "lattice": lattice_public}
    return (dh_private, lattice_private), {**hello, "signature": sign(identity[0], repr(hello))}


def answer_hello(kem, hello, pinned):
    """The sender's side. `pinned` is the identity key that it expects, or None if it does not check."""
    signed = {name: hello[name] for name in ("identity", "dh", "lattice")}
    if pinned is not None and not (hello["identity"] == pinned and signature_is_valid(pinned, repr(signed), hello["signature"])):
        return None, None
    private, public = new_pair()
    reply, secret = {"dh": public, "lattice": None}, FIXED_SECRET
    if kem != "fixed":
        secret = _hash(pow(hello["dh"], private, P))
    if kem == "xwing":
        lattice_secret, reply["lattice"] = lattice_send(hello["lattice"])
        secret = _hash(secret, lattice_secret)
    return root_key(secret, hello, reply), reply


def root_key(secret, hello, reply):
    return hmac.digest(secret, _hash("handshake", hello, reply), "sha256")


def open_reply(kem, private, hello, reply):
    """The receiver's side: the same root key from the private keys."""
    secret = FIXED_SECRET
    if kem != "fixed":
        secret = _hash(pow(reply["dh"], private[0], P))
    if kem == "xwing":
        secret = _hash(secret, lattice_open(private[1], reply["lattice"]))
    return root_key(secret, hello, reply)


# ---------- The messages: ratchet, AEAD and transport framing ----------

def message_keys(root, ratchet):
    """The keys of the two messages. With the ratchet, the chain moves on and forgets the old key."""
    if not ratchet:
        return [hmac.digest(root, b"message", "sha256")] * 2
    return [hmac.digest(root, b"message", "sha256"), hmac.digest(hmac.digest(root, b"chain", "sha256"), b"message", "sha256")]


def seal(key, nonce, text):
    """The stream depends on the key and the nonce only, as in AES-GCM. The tag has 32 bytes."""
    body = _xor(text, shake_256(key + nonce).digest(len(text)))
    return body + hmac.digest(key, nonce + body, "sha256")


def unseal(key, nonce, sealed):
    body, tag = sealed[:-32], sealed[-32:]
    if not hmac.compare_digest(tag, hmac.digest(key, nonce + body, "sha256")):
        return None
    return _xor(body, shake_256(key + nonce).digest(len(body)))


def add_framing(data):
    """Four marker bytes, the length, the data, and zeros up to a multiple of 64. There is no key in it."""
    return b"\xaa" * 4 + len(data).to_bytes(4, "big") + data + bytes(-len(data) % 64)


def remove_framing(wire):
    return wire[8:8 + int.from_bytes(wire[4:8], "big")]


def send_two(case, root):
    """The two frames as they go over the wire: a nonce that everybody sees, and the bytes."""
    keys = message_keys(root, case["ratchet"])
    nonces = [b"\x07" * 12] * 2 if case["nonce_reuse"] else [secrets.token_bytes(12) for _ in range(2)]
    frames = []
    for key, nonce, text in zip(keys, nonces, (MESSAGE, ROUTINE)):
        data = seal(key, nonce, text) if case["aead"] else text
        frames.append((nonce, add_framing(data) if case["transport"] else data))
    return frames, keys


# ---------- The adversaries. Each one returns what it reads, and says how ----------

def _first_text(case, frames, key):
    """Try one message key on the first frame."""
    nonce, wire = frames[0]
    data = remove_framing(wire) if case["transport"] else wire
    return unseal(key, nonce, data) if case["aead"] else data


def only_watch(case, hello, reply, frames):
    """What every adversary can do: look at the wire, and use what it already knows."""
    if not case["aead"]:
        return _first_text(case, frames, None), "Nothing was encrypted, so the text was on the wire."
    root = root_key(FIXED_SECRET, hello, reply)
    text = _first_text(case, frames, message_keys(root, case["ratchet"])[0])
    if text is not None:
        return text, "Without key agreement the session key comes from a fixed secret that the adversary has too."
    if frames[0][0] == frames[1][0]:  # the same nonce twice, so perhaps the same stream twice
        first, second = (remove_framing(wire) if case["transport"] else wire for _, wire in frames)
        guess = _xor(_xor(first[:-32], second[:-32]), ROUTINE)
        return guess, "The nonce and the key were both used twice, so the known second message uncovered the first one."
    return None, ""


def sit_in_the_middle(case, kem, identity):
    """A2 answers in the receiver's place, with a valid signature under its own identity key."""
    own = new_pair()
    private, hello = new_hello(kem, own)
    root, reply = answer_hello(kem, hello, identity if case["authenticate"] else None)
    if root is None:
        return None
    frames, _ = send_two(case, root)
    return _first_text(case, frames, message_keys(open_reply(kem, private, hello, reply), case["ratchet"])[0])


def quantum(case, kem, hello, reply, frames):
    """A4 solves the discrete logarithm of the recorded handshake. For the lattice part it has no key."""
    private = (solve_discrete_log(hello["dh"]), [0] * N)
    return _first_text(case, frames, message_keys(open_reply(kem, private, hello, reply), case["ratchet"])[0])


SAFE = {
    "A1": "The observer saw only encrypted bytes, under a key that came from the key agreement.",
    "A2": "The sender expected another identity key and refused the attacker's handshake.",
    "A3": "The ratchet had moved on, so the stolen key of the second message did not open the first one.",
    "A4": "Solving X25519 was not enough, because X-Wing also mixes in the secret of ML-KEM-768.",
}
READ = {
    "A2": "Nobody checked the identity key, so the attacker completed the handshake in the receiver's place.",
    "A3": "Without the ratchet one key covers both messages, so the key that was stolen later opened the first one.",
    "A4": "X25519 stood alone, so the recorded handshake gave the quantum computer the session key.",
}


def run_case(case):
    """Send both messages through the channel, and let the adversary try everything that it can do."""
    kem, identity = kem_of(case), new_pair()
    private, hello = new_hello(kem, identity)
    root, reply = answer_hello(kem, hello, identity[1])
    if open_reply(kem, private, hello, reply) != root:
        raise RuntimeError("The two sides did not agree on a key. Run again.")
    frames, keys = send_two(case, root)

    text, how = only_watch(case, hello, reply, frames)
    if text == MESSAGE:
        return Outcome(True, how)
    adversary = case["adversary"]
    if adversary == "A2":
        text = sit_in_the_middle(case, kem, identity[1])
    elif adversary == "A3":
        text = _first_text(case, frames, keys[1])  # it steals the key that is in use for message 2
    elif adversary == "A4":
        text = quantum(case, kem, hello, reply, frames)
    return Outcome(True, READ[adversary]) if text == MESSAGE else Outcome(False, SAFE[adversary])


# ---------- Drawing the cases ----------

def read_case(case):
    """Think a case through on paper: the right answer, and eight careless ones.

    Careless: "the transport layer hides the message", "a repeated nonce is always fatal", "a repeated
    nonce never matters", "each adversary meets only its own layer", "without authentication everybody
    reads", "without the ratchet everybody reads", "with X25519 everybody reads", "encryption is enough,
    even without key agreement".
    """
    adversary, agreed, aead, ratchet = case["adversary"], case["key_agreement"], case["aead"], case["ratchet"]
    same_stream = case["nonce_reuse"] and not ratchet
    own = {"A1": False, "A2": not case["authenticate"], "A3": not ratchet, "A4": case["kem"] != "xwing"}[adversary]
    watching = not agreed or not aead or same_stream
    right = watching or own
    return (right,
            (watching and not case["transport"]) or own,
            not agreed or not aead or case["nonce_reuse"] or own,
            not agreed or not aead or own,
            watching if adversary == "A1" else own,
            right or not case["authenticate"],
            right or not ratchet,
            right or case["kem"] != "xwing",
            not aead or same_stream or own)


def _chance(part, whole):
    return secrets.randbelow(whole) < part


def _random_case(adversary):
    case = {"adversary": adversary, "key_agreement": _chance(3, 4), "kem": "xwing" if _chance(1, 2) else "x25519",
            "authenticate": _chance(1, 2), "aead": _chance(3, 4), "transport": _chance(2, 3),
            "ratchet": _chance(1, 2), "nonce_reuse": _chance(1, 2)}
    # A nonce belongs to encryption. Without encryption there is none that could repeat.
    return case if case["aead"] else {**case, "nonce_reuse": False}


def _case_with(adversary, answer):
    case = _random_case(adversary)
    while read_case(case)[0] != answer:
        case = _random_case(adversary)
    return case


def draw_cases():
    """Draw the answers first, then channels that have them and that catch all eight careless rules."""
    answers = draw_answers(CASES, LEAST)
    while True:
        cases = [_case_with(adversary, answer) for adversary, answer in zip(shuffled(ADVERSARIES), answers)]
        for _ in range(60):
            right, *careless = zip(*map(read_case, cases))
            if right not in careless:
                return cases
            place = secrets.randbelow(CASES)  # change one channel and look again
            cases[place] = _case_with(cases[place]["adversary"], answers[place])


def create_game(exercise, cases=None):
    if exercise not in EXERCISES:
        raise ValueError(f"choose one of: {', '.join(EXERCISES)}")
    cases = cases or draw_cases()
    return Game(RULES, Round({"cases": cases}, [f"case {number}" for number in range(1, len(cases) + 1)],
                             lambda: [run_case(case) for case in cases]))
