import starter from '../python/starters/which_check_stops_it.py?raw';
import solution from '../python/solutions/which_check_stops_it.py?raw';
import { mountScenarioPanel } from './challenge/panel';
import { createBlindSignGame } from './challenge/which-check-stops-it';

export function mountBlindSignChallenge(panel: HTMLElement, reveal: () => void): void {
  mountScenarioPanel(panel, {
    lab: 'blind-sign',
    level: 'Advanced',
    goal: 'Predict which check stops each attempt to use a blind-signed coin, ballot or claim, or that no check stops it.',
    intro:
      'In the exhibits you spent one coin twice and tried one forged coin. Now eight attempts come in a row, at a merchant, a ballot box and a credential checker. You write the rule that says what happens to each of them. Then the lab makes every signature with its own keys, runs both checks and keeps the ledgers.',
    rules:
      'Every game has 8 new attempts. At least 3 of them are accepted, at least 2 are stopped by the signature check, and at least 1 is stopped by the ledger. There are 1,044 possible lists of answers and all are equally likely, so guessing wins about 1 game in 1,000. You win a game when all 8 predictions are right. An exception, a wrong return type or a timeout stops the run as an error, and an error is never counted as a win.',
    exercise: {
      id: 'which-check-stops-it',
      label: 'Follow the two checks',
      description:
        'Six signatures were made. Some of them are not valid for what they are used for, because of the issuer, the text or the blinding. Eight attempts then happen in order. Every place first checks the signature with the key that it trusts. If the signature is valid and the place keeps a ledger, it looks whether the text was accepted there before. Your program must name the check that stops each attempt, or say that the attempt is accepted.',
      inputHint:
        'Return a list of 8 answers, in the order of the attempts. Each answer is "accepted", "signature" or "ledger".',
      apiHint:
        'def predict(scenario) -> list[str]. Call scenario.info() with nothing between the parentheses. It returns a dictionary with "places", "signatures" and "attempts". "places" gives for "merchant", "ballot_box" and "credential_checker" the "trusted_key", an issuer, and "keeps_ledger", True or False. Each signature has "signature", its name, "signed_by", an issuer or "nobody", "signed_text", the text inside the blinding, and "unblinded", which is False when the blinding was not removed. Each attempt has "attempt", its name, "place", "text" and "signature", the name of the signature that is shown.',
      explanation:
        'The success rate is the percentage of fresh scenarios for which all your predictions were right. The result is about the two checks in this lab. It does not show that nobody can forge a blind signature, and it does not measure how well the blinding hides who a coin belongs to.',
      card: {
        construction:
          'The signatures are the textbook blind RSA signatures of Exhibits 1, 3, 4 and 5. The holder blinds the hash of a text, the issuer signs without seeing it, and the holder removes the blinding. The issuers have three different keys. A signature by "nobody" is a random number.',
        game: 'The attempts happen in the order P1 to P8. All ledgers start empty. When both checks pass, the place accepts the attempt and writes the text into its ledger. The merchant and the ballot box have separate ledgers. The credential checker has none.',
        budget: 'Reading the scenario is free, and you may do it up to 8 times. You get one list of answers per game.',
        predict:
          'Suppose that a coin is first shown with a wrong signature and then with the right one. Before you run anything, decide what the merchant does with the second attempt.',
        notes: [
          'The signature check comes first. When it fails, the answer is "signature", even if the text is also in the ledger.',
          'The issuer never saw the signed text. The list shows it to you, because you see everything in this game.',
          'The same signature can be shown more than once.',
        ],
        links: [
          { href: 'https://doi.org/10.1007/978-1-4757-0602-4_18', label: 'Chaum: Blind Signatures for Untraceable Payments' },
          { href: 'https://doi.org/10.17487/RFC9474', label: 'RFC 9474: RSA Blind Signatures' },
        ],
      },
      starter,
      solution,
      solutionTitle: 'First the signature, then the ledger.',
      prediction: 'Every fresh game is won: 100% success.',
      solutionExplanation:
        'The program asks three questions about the signature. Did the issuer that this place trusts sign it? Is it on this text? Was the blinding removed? If one answer is no, the signature check stops the attempt. A valid signature proves that the issuer signed the text, but a copy of it is just as valid. Only the ledger can see that a coin or ballot comes back. The program therefore remembers every coin and ballot that was accepted. It does not remember refused attempts, because nothing was spent. The credential checker keeps no ledger, so it accepts the same claim again and again. That is right for a claim that may be shown many times, and it is also why a stolen copy works.',
      createGame: () => createBlindSignGame(),
    },
    returnShape:
      'In this lab, <code>predict(scenario)</code> returns a list of 8 answers, for example <code>return ["accepted", "ledger", "signature", "accepted", "signature", "accepted", "accepted", "ledger"]</code>.',
    classroom: {
      steps: [
        'Run the starter without changing it. Take one game and mark for each signature where it is valid and for which text.',
        'Go through the attempts in order and write down the ledgers of the merchant and the ballot box after each one.',
        'Finish the program and compare your measured success with your prediction.',
        'Change the solution so that a refused attempt is also written into the ledger. Find an attempt that it gets wrong, and say what an attacker could do to other people’s coins if a real merchant worked like this.',
        'The bank cannot see the coin that it signs. Say why it can still stop a double spend, and what it cannot find out about the person who spends.',
      ],
      handIn: 'Hand in your program, the exported results and your answers to the last two steps.',
    },
  }, reveal);
}
