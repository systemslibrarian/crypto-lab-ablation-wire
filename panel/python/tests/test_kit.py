"""Checks for the take-home kit. Run from the kit's folder: python3 -m unittest discover -s tests"""

import itertools
import json
import unittest
from collections import Counter

from kit_checks import ROOT, FrameChecks, oracle, run_game

CHANNELS = json.loads((ROOT / "fixtures" / "channels.json").read_text(encoding="utf-8"))["cases"]


class AblationWireTests(FrameChecks, unittest.TestCase):
    EXERCISE = "who-reads-the-message"
    SOLUTION = STARTER = "who_reads_the_message.py"
    # This program thinks that the transport layer hides the message, because the bytes look strange.
    CONTROL = ('or same_stream:\n        return True', 'or same_stream:\n        return not case["transport"]')
    WRONG_ITEMS = (1, 0, "True", None, [True])

    def test_channels_worked_out_by_hand_are_reproduced(self):
        cases, right = [one["case"] for one in CHANNELS], [one["answer"] for one in CHANNELS]
        for one in CHANNELS:
            with self.subTest(one["why"]):
                self.assertEqual(oracle.run_case(one["case"]).answer, one["answer"])
                self.assertEqual(oracle.read_case(one["case"])[0], one["answer"])
        game = oracle.create_game(self.EXERCISE, cases)
        self.assertEqual(self.program()(run_game.open_oracle(game)[0]), right)

    def test_every_game_makes_sense_and_all_careless_rules_fail(self):
        for _ in range(200):
            cases = oracle.draw_cases()
            self.assertEqual(sorted(case["adversary"] for case in cases), oracle.ADVERSARIES)
            right, *careless = zip(*map(oracle.read_case, cases))
            self.assertNotIn(right, careless)
            self.assertTrue(3 <= sum(right) <= 5)
            self.assertFalse(any(case["nonce_reuse"] and not case["aead"] for case in cases))

    def test_the_paper_answer_and_the_real_attack_agree_in_every_channel(self):
        names = ["key_agreement", "authenticate", "aead", "transport", "ratchet", "nonce_reuse"]
        answers = Counter()
        for adversary, kem in itertools.product(("A1", "A2", "A3", "A4"), ("x25519", "xwing")):
            for values in itertools.product((True, False), repeat=6):
                case = {"adversary": adversary, "kem": kem, **dict(zip(names, values))}
                outcome = oracle.run_case(case)
                self.assertEqual(outcome.answer, oracle.read_case(case)[0], case)
                self.assertTrue(outcome.why.endswith("."))
                answers[outcome.answer] += 1
        self.assertEqual(sum(answers.values()), 512)

    def test_the_building_blocks(self):
        for _ in range(20):
            private, public = oracle.lattice_pair()
            secret, sealed = oracle.lattice_send(public)
            self.assertEqual(oracle.lattice_open(private, sealed), secret)
            self.assertNotEqual(oracle.lattice_open([0] * oracle.N, sealed), secret)
        private, public = oracle.new_pair()
        self.assertEqual(oracle.solve_discrete_log(public), private)
        signature = oracle.sign(private, "hello")
        self.assertTrue(oracle.signature_is_valid(public, "hello", signature))
        self.assertFalse(oracle.signature_is_valid(public, "hallo", signature))
        for size in (0, 1, 55, 56, 57, 200):
            wire = oracle.add_framing(b"x" * size)
            self.assertEqual((len(wire) - 8) % 64, 0)
            self.assertEqual(oracle.remove_framing(wire), b"x" * size)
        self.assertIsNone(oracle.unseal(b"k", b"n", oracle.seal(b"k", b"n", b"text")[:-1] + b"?"))

    def test_the_ratchet_changes_the_key_and_only_the_key(self):
        first, second = oracle.message_keys(b"root", True)
        self.assertNotEqual(first, second)
        self.assertEqual(oracle.message_keys(b"root", False), [first, first])


if __name__ == "__main__":
    unittest.main()
