# Blind Sign Python kit

This kit plays the same game as the
[Challenge on the page](https://systemslibrarian.github.io/crypto-lab-blind-sign/#challenge),
on your own computer. You need Python 3.10 or newer. There is nothing to install.

## Start here

1. Open `starters/which_check_stops_it.py` and read it. It prints the three places, the signatures and the attempts.
2. Run it. It says that every attempt is accepted, so it wins no games yet.

   ```sh
   python3 run_game.py starters/which_check_stops_it.py
   ```

3. Finish the program, so that it names the check that stops each attempt.

On Windows, type `py` instead of `python3`.

## The exercise

People try to use blind-signed coins, ballots and claims at three places. Some of the signatures are not
valid, and some coins and ballots are shown twice. Which check stops each attempt?

`scenario.info()` returns a dictionary:

| Name | Value |
| --- | --- |
| `places` | a dictionary with `merchant`, `ballot_box` and `credential_checker`. Each has `trusted_key`, the issuer whose public key it uses, and `keeps_ledger`, `True` or `False` |
| `signatures` | a list of six signatures, each a dictionary with `signature`, `signed_by`, `signed_text` and `unblinded` |
| `attempts` | a list of eight attempts in the order in which they happen, each a dictionary with `attempt`, `place`, `text` and `signature` |

`signature` is the name of a signature, `S1` to `S6`. `signed_by` is the issuer that signed the blinded
text, and `signed_text` is the text that was inside the blinding. The issuer never saw it. `unblinded` is
`False` when the holder forgot to remove the blinding factor. One signature can have `signed_by` equal to
`nobody`. It is a random number that somebody made up, and its `signed_text` is `None`.

Every place first checks whether the signature is valid for the text under its trusted key. If the
signature is valid and the place keeps a ledger, it then looks for the text in its ledger. When both
checks pass, it accepts the attempt and writes the text into the ledger. All ledgers start empty.

`predict(scenario)` must return a list of eight answers, in the same order as `attempts`:

| Answer | Meaning |
| --- | --- |
| `"accepted"` | both checks pass, or the place keeps no ledger and the signature is valid |
| `"signature"` | the signature check stops the attempt |
| `"ledger"` | the signature is valid, but the text is already in the ledger |

You win a game when all eight answers are right. There are 1,044 possible lists of answers and all are
equally likely, so guessing wins about 1 game in 1,044. You may call `scenario.info()` up to 8 times per
game.

`run_game.py` prints what happened in each game, then your success rate with a 95% interval.
Add `--trials 20` to play more games.

As on the page, your program runs in its own Python process and gets only the methods of the scenario.
The keys stay in the other process, and the attempts run only after your answer is in. Your program may
use 4 seconds for each game. An error, a broken rule or more time than that ends the whole run, and the
stopped game is not a win and not a loss.

## One difference from the page

The page uses RSA keys with 2048 bits. Making keys is slow in plain Python, so the keys here have 1024
bits. That is too small for real use. The steps are the same: hash the text with SHA-256, blind it, sign
it, remove the blinding and verify it. The right answers do not depend on the size of the key.

## What is in the kit

- `starters/`: the program for you to finish.
- `solutions/`: a worked answer. Try it yourself first.
- `oracle.py`: the issuers, the blind signatures and the three places.
- `run_game.py`: plays the games and counts the wins.
- `labkit/`: the frame of the game, the separate process and small helper functions. You do not need
  to read it.
- `tests/` and `fixtures/`: checks for the kit itself. Run them with
  `python3 -m unittest discover -s tests`.

This is a teaching program and nobody has audited it. Do not use it for real coins or votes. Real
systems should use a maintained and reviewed library.
