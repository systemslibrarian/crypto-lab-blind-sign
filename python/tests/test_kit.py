"""Checks for the take-home kit. Run from the kit's folder: python3 -m unittest discover -s tests"""

import json
import unittest
from itertools import product
from types import SimpleNamespace

from kit_checks import ROOT, FrameChecks, oracle, run_game

SCENARIOS = json.loads((ROOT / "fixtures" / "attempts.json").read_text(encoding="utf-8"))["scenarios"]


class BlindSignTests(FrameChecks, unittest.TestCase):
    EXERCISE = "which-check-stops-it"
    SOLUTION = STARTER = "which_check_stops_it.py"
    # This program says that a valid signature is enough.
    CONTROL = ('elif one["text"] in used:', "elif False:")
    WRONG_ITEMS = (True, 1, "Accepted", "", None, ["ledger"])

    def wrong(self, answer):
        return "accepted" if answer != "accepted" else "ledger"

    def test_attempts_worked_out_by_hand_are_reproduced(self):
        for one in SCENARIOS:
            with self.subTest(one["why"]):
                scenario = one["signatures"], one["attempts"]
                self.assertEqual([outcome.answer for outcome in oracle.run_attempts(*scenario)], one["outcomes"])
                self.assertEqual([line[0] for line in oracle.read_attempts(*scenario)], one["outcomes"])
                game = oracle.create_game(self.EXERCISE, scenario)
                self.assertEqual(self.program()(run_game.open_oracle(game)[0]), one["outcomes"])

    def test_every_scenario_makes_sense(self):
        self.assertEqual(sum(map(oracle.feasible, product(oracle.ANSWERS, repeat=8))), 1044)
        for _ in range(1000):
            signatures, attempts = oracle.draw_scenario()
            self.assertEqual([one["signature"] for one in signatures], [f"S{number}" for number in range(1, 7)])
            self.assertEqual([one["attempt"] for one in attempts], oracle.ATTEMPTS)
            right, *careless = zip(*oracle.read_attempts(signatures, attempts))
            self.assertTrue(oracle.feasible(right))
            self.assertNotIn(right, careless)

    def test_blind_rsa_with_small_numbers(self):
        # The key of the page's worked example: n = 61 * 53, e = 17, d = 2753. Then 65^17 = 2790 mod n,
        # so the signature on 2790 is 65, whatever the blinding factor is.
        key = SimpleNamespace(n=3233, e=17)
        for r in (2, 71, 3232):
            blinded = 2790 * pow(r, key.e, key.n) % key.n
            self.assertEqual(oracle.unblind(pow(blinded, 2753, key.n), r, key), 65)

    def test_a_signature_fits_one_text_and_one_key_and_only_after_unblinding(self):
        bank, other = oracle.issuer("bank"), oracle.issuer("voting_authority")
        self.assertEqual(bank.n.bit_length(), oracle.KEY_BITS)
        blinded, r = oracle.blind("coin-1", bank)
        signature = oracle.unblind(bank.sign_blinded(blinded), r, bank)
        self.assertTrue(oracle.verify("coin-1", signature, bank))
        for text, value, key in (("coin-2", signature, bank), ("coin-1", signature, other), ("coin-1", signature ^ 1, bank),
                                 ("coin-1", bank.sign_blinded(blinded), bank)):
            self.assertFalse(oracle.verify(text, value, key))
        self.assertNotEqual(blinded, oracle.blind("coin-1", bank)[0])


if __name__ == "__main__":
    unittest.main()
