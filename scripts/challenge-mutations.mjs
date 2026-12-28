/**
 * One deliberate mistake per entry, in the code that decides who wins the Challenge.
 * check-challenge-mutations.mjs applies them one at a time and requires the named test to fail.
 */
export const sourceFile = 'src/challenge/which-check-stops-it.ts';
export const testFile = 'src/challenge';

const frame = 'src/challenge/scenario-game.ts';
const byHand = "reproduces every attempt that was worked out by hand, with real blind signatures";

export const mutations = [
  // The win and lose check.
  { name: 'a game with a wrong prediction is won', owner: 'is won only when every prediction is right', file: frame,
    before: 'won: right === cases.length',
    after: 'won: right >= cases.length - 1' },
  { name: 'a wrong prediction counts as right', owner: "is won in fresh games by asking both checks, and never by asking the signature only",
    before: "prediction === answer,",
    after: "prediction !== answer," },
  // The lab's own outcome.
  { name: "every signature is unblinded", owner: byHand,
    before: "one.unblinded ? unblindSignature",
    after: "one.unblinded || !one.unblinded ? unblindSignature" },
  { name: "the ledger never remembers", owner: byHand,
    before: "if (answer === 'accepted') ledger?.add(text);",
    after: "if (answer === 'ledger') ledger?.add(text);" },
  { name: "every place trusts the bank", owner: byHand,
    before: "keys[trusted_key].publicKey, text",
    after: "keys[trusted_key === 'bank' ? trusted_key : 'bank'].publicKey, text" },
];
