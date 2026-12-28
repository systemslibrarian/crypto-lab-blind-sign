"""The Blind Sign game: eight attempts to use blind-signed coins, ballots and claims.

Your job is to predict which check stops each attempt, or that it is accepted.

This file is a separate Python version of the game on the page. It uses the same textbook blind RSA
with SHA-256: blind, sign, unblind, verify. The only difference is the size of the keys. They have
1024 bits here and 2048 bits on the page, because making keys is slow in plain Python.
"""

import hashlib
import secrets
from functools import cache
from math import gcd

from labkit.scenario import Game, Outcome, Round, Rules, shuffled

EXERCISES = ("which-check-stops-it",)
ATTEMPTS = ["P1", "P2", "P3", "P4", "P5", "P6", "P7", "P8"]
ANSWERS = ("accepted", "signature", "ledger")
KEY_BITS = 1024

# Each place trusts one public key. The credential checker keeps no ledger, as on the page.
PLACES = {
    "merchant": {"trusted_key": "bank", "keeps_ledger": True},
    "ballot_box": {"trusted_key": "voting_authority", "keeps_ledger": True},
    "credential_checker": {"trusted_key": "credential_issuer", "keeps_ledger": False},
}
CLAIMS = ("over18=true", "over21=true", "student=true", "resident=true")

SHAPE = '"accepted", "signature" or "ledger".'
SAY = {"accepted": "that it is accepted", "signature": "that the signature check stops it", "ledger": "that the ledger stops it"}


def _read(item, place):
    if not isinstance(item, str) or item not in ANSWERS:
        raise ValueError(f"Item {place} of your list is not one of the three answers: {SHAPE}")
    return item


RULES = Rules("attempt", SHAPE, _read, lambda prediction, answer: prediction == answer, SAY.get)


# ---------- Blind RSA (Chaum, 1983), the textbook form of the page's Exhibit 1 ----------

def _is_prime(number):
    """Miller and Rabin's test with 20 random bases."""
    if any(number % small == 0 for small in (3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)):
        return False
    odd, twos = number - 1, 0
    while odd % 2 == 0:
        odd, twos = odd // 2, twos + 1
    for _ in range(20):
        x = pow(2 + secrets.randbelow(number - 3), odd, number)
        if x not in (1, number - 1):
            for _ in range(twos - 1):
                x = x * x % number
                if x == number - 1:
                    break
            else:
                return False
    return True


def _prime(bits, e):
    while True:
        number = secrets.randbits(bits) | 3 << bits - 2 | 1
        if (number - 1) % e and _is_prime(number):
            return number


class Issuer:
    """Signs blinded values. It never sees what is inside them."""

    def __init__(self, bits=KEY_BITS, e=65537):
        p = q = _prime(bits // 2, e)
        while q == p:
            q = _prime(bits // 2, e)
        self.n, self.e = p * q, e
        self._d = pow(e, -1, (p - 1) * (q - 1))

    def sign_blinded(self, blinded):
        return pow(blinded, self._d, self.n)


@cache
def issuer(name):
    """The long-lived key of one issuer. It is made once and serves all games of a run."""
    return Issuer()


def number_of(text, n):
    return int.from_bytes(hashlib.sha256(text.encode()).digest(), "big") % n


def blind(text, key):
    """Return the blinded text, and the secret factor r that removes the blinding later."""
    r = 0
    while gcd(r, key.n) != 1:
        r = 2 + secrets.randbelow(key.n - 2)
    return number_of(text, key.n) * pow(r, key.e, key.n) % key.n, r


def unblind(blinded_signature, r, key):
    return blinded_signature * pow(r, -1, key.n) % key.n


def verify(text, signature, key):
    return pow(signature, key.e, key.n) == number_of(text, key.n)


# ---------- Running the attempts ----------

def run_attempts(signatures, attempts):
    """Make every signature, then let the three places check the attempts in order."""
    values = {}
    for one in signatures:
        if one["signed_by"] == "nobody":
            values[one["signature"]] = 2 + secrets.randbelow(issuer("bank").n - 2)
            continue
        key = issuer(one["signed_by"])
        blinded, r = blind(one["signed_text"], key)
        value = key.sign_blinded(blinded)
        values[one["signature"]] = unblind(value, r, key) if one["unblinded"] else value
    ledgers = {place: set() for place, rules in PLACES.items() if rules["keeps_ledger"]}
    outcomes = []
    for one in attempts:
        place, text = one["place"], one["text"]
        where, key_name = place.replace("_", " "), PLACES[place]["trusted_key"].replace("_", " ")
        ledger = ledgers.get(place)
        if not verify(text, values[one["signature"]], issuer(PLACES[place]["trusted_key"])):
            answer, why = "signature", f"{one['signature']} is not a valid signature of the {key_name} on {text}, so the signature check stopped it."
        elif ledger is None:
            answer, why = "accepted", f"The signature on {text} is valid, and the {where} keeps no ledger, so the attempt was accepted."
        elif text in ledger:
            answer, why = "ledger", f"The signature on {text} is valid, but {text} was already in the ledger of the {where}."
        else:
            ledger.add(text)
            answer, why = "accepted", f"The signature on {text} is valid and {text} was not in the ledger of the {where}, so the attempt was accepted."
        outcomes.append(Outcome(answer, why))
    return outcomes


# ---------- Working it out on paper, and drawing a game ----------

def faults(signature, attempt):
    """How many of the three conditions of a valid signature fail."""
    return ((signature["signed_by"] != PLACES[attempt["place"]]["trusted_key"])
            + (signature["signed_text"] != attempt["text"]) + (not signature["unblinded"]))


def read_attempts(signatures, attempts):
    """For each attempt: the right answer, and what four careless rules say."""
    made = {one["signature"]: one for one in signatures}
    accepted, presented, passed_anywhere, lines = set(), set(), set(), []
    for one in attempts:
        text, signature = one["text"], made[one["signature"]]
        valid, ledger = not faults(signature, one), PLACES[one["place"]]["keeps_ledger"]

        def stop(is_valid, is_used):
            return "signature" if not is_valid else "ledger" if is_used else "accepted"

        lines.append((stop(valid, text in accepted),
                      stop(valid, False),                          # a valid signature is enough
                      stop(valid, ledger and text in presented),   # an attempt that failed also uses up the text
                      stop(valid, text in passed_anywhere),        # every place keeps a ledger
                      stop(signature["signed_text"] == text, text in accepted)))  # only the signed text counts
        presented.add(text)
        if valid:
            passed_anywhere.add(text)
            if ledger:
                accepted.add(text)
    return lines


def feasible(answers):
    """Can these answers happen in a game that catches all four careless rules?

    Two accepted attempts show the same claim twice. The rest are coins and ballots. One of those has
    to come after a refused attempt, and one before the first attempt that the ledger stops.
    """
    places = {answer: [number for number, one in enumerate(answers) if one == answer] for answer in ANSWERS}
    yes, bad, used = places["accepted"], places["signature"], places["ledger"]
    if len(yes) < 3 or len(bad) < 2 or len(used) < 1:
        return False
    if len(yes) == 3:
        return any(bad[0] < one < used[0] for one in yes)
    return any(bad[0] < one for one in yes) and any(one < used[0] for one in yes)


def draw_answer_list():
    """Every feasible list is equally likely."""
    while True:
        answers = [secrets.choice(ANSWERS) for _ in ATTEMPTS]
        if feasible(answers):
            return answers


def _random_signatures():
    numbers = shuffled(range(100, 1000))[:4]
    texts = {"merchant": [f"coin-{numbers[0]}", f"coin-{numbers[1]}"],
             "ballot_box": [f"ballot-{numbers[2]}", f"ballot-{numbers[3]}"],
             "credential_checker": shuffled(CLAIMS)[:2]}
    names = list(PLACES)
    made = [(PLACES[place]["trusted_key"], texts[place][0], True) for place in names]
    kinds = shuffled(["second text", "wrong issuer", "still blinded", "made up"])[:3]
    for kind in kinds:
        place = secrets.choice(names)
        if kind == "second text":
            made.append((PLACES[place]["trusted_key"], texts[place][1], True))
        elif kind == "wrong issuer":
            other = secrets.choice([name for name in names if name != place])
            made.append((PLACES[other]["trusted_key"], secrets.choice(texts[place]), True))
        elif kind == "still blinded":
            made.append((PLACES[place]["trusted_key"], secrets.choice(texts[place]), False))
        else:
            made.append(("nobody", None, False))
    return texts, [{"signature": f"S{number + 1}", "signed_by": by, "signed_text": text, "unblinded": unblinded}
                   for number, (by, text, unblinded) in enumerate(shuffled(made))]


def _fill(answers, valid, refused):
    """Choose one attempt for each answer, in order. Return None when there is a dead end."""
    attempts, used = [], set()
    for name, answer in zip(ATTEMPTS, answers):
        fits = refused if answer == "signature" else [one for one in valid if (one["text"] in used) == (answer == "ledger")]
        if not fits:
            return None
        chosen = secrets.choice(fits)
        attempts.append({"attempt": name, **chosen})
        if answer == "accepted" and PLACES[chosen["place"]]["keeps_ledger"]:
            used.add(chosen["text"])
    return attempts


def draw_scenario():
    """Draw the answers first, then attempts that have them and that catch every careless rule."""
    answers = draw_answer_list()
    while True:
        texts, signatures = _random_signatures()
        choices = [({"place": place, "text": text, "signature": one["signature"]}, one)
                   for place in PLACES for text in texts[place] for one in signatures]
        valid = [attempt for attempt, one in choices if faults(one, attempt) == 0]
        # One thing is wrong with a refused signature, or nobody made it. The text also has a valid signature.
        refused = [attempt for attempt, one in choices if (faults(one, attempt) == 1 or one["signed_by"] == "nobody")
                   and attempt["text"] in {good["text"] for good in valid}]
        for _ in range(30):
            attempts = _fill(answers, valid, refused)
            if attempts:
                columns = list(zip(*read_attempts(signatures, attempts)))
                if columns[0] not in columns[1:]:
                    return signatures, attempts


def create_game(exercise, scenario=None):
    if exercise not in EXERCISES:
        raise ValueError(f"choose one of: {', '.join(EXERCISES)}")
    signatures, attempts = scenario or draw_scenario()
    info = {"places": PLACES, "signatures": signatures, "attempts": attempts}
    return Game(RULES, Round(info, [f"attempt {one['attempt']}" for one in attempts], lambda: run_attempts(signatures, attempts)))
