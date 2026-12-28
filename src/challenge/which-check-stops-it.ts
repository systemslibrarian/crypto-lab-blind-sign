/**
 * Challenge game: which check stops it?
 *
 * Eight attempts to use blind-signed coins, ballots and claims, in order, at three places. The
 * student predicts for each whether it is accepted, or which check stops it. Then the lab makes
 * every signature with its own blind RSA and lets the three places check the attempts.
 */
import type { StudentGame } from 'crypto-lab-hidden-bit/experiments';

import { createBlindRequest, createRsaIssuer, randomCoprime, unblindSignature, verifyMessageSignature, type RsaIssuer } from '../blind';
import { createScenarioGame, pick, randomBelow, shuffled, type Outcome, type ScenarioRules } from './scenario-game';

const NAMES = ['P1', 'P2', 'P3', 'P4', 'P5', 'P6', 'P7', 'P8'] as const;
const ANSWERS = ['accepted', 'signature', 'ledger'] as const;
export type Answer = (typeof ANSWERS)[number];

type IssuerName = 'bank' | 'voting_authority' | 'credential_issuer';
type PlaceName = 'merchant' | 'ballot_box' | 'credential_checker';
/** Each place trusts one public key. The credential checker keeps no ledger, as in exhibit 5. */
export const PLACES: Readonly<Record<PlaceName, { readonly trusted_key: IssuerName; readonly keeps_ledger: boolean }>> = {
  merchant: { trusted_key: 'bank', keeps_ledger: true },
  ballot_box: { trusted_key: 'voting_authority', keeps_ledger: true },
  credential_checker: { trusted_key: 'credential_issuer', keeps_ledger: false },
};
const PLACE_NAMES = Object.keys(PLACES) as PlaceName[];
const CLAIMS = ['over18=true', 'over21=true', 'student=true', 'resident=true'] as const;

export type Signature = { signature: string; signed_by: IssuerName | 'nobody'; signed_text: string | null; unblinded: boolean };
export type Attempt = { attempt: string; place: PlaceName; text: string; signature: string };
export interface Scenario { readonly signatures: readonly Signature[]; readonly attempts: readonly Attempt[] }

const SHAPE = '"accepted", "signature" or "ledger".';
const SAY: Readonly<Record<Answer, string>> = {
  accepted: 'that it is accepted',
  signature: 'that the signature check stops it',
  ledger: 'that the ledger stops it',
};
export const rules: ScenarioRules<Answer> = {
  exercise: 'which-check-stops-it',
  noun: 'attempt',
  shape: SHAPE,
  read(item, place) {
    const answer = ANSWERS.find((one) => one === item);
    if (!answer) throw new Error(`Item ${place} of your list is not one of the three answers: ${SHAPE}`);
    return answer;
  },
  agrees: (prediction, answer) => prediction === answer,
  say: (prediction) => SAY[prediction],
  toWire: (value) => value,
};

/* ---------- The answers on paper ---------- */

/** How many of the three conditions of a valid signature fail. */
const faults = (signature: Signature, { place, text }: Pick<Attempt, 'place' | 'text'>): number =>
  Number(signature.signed_by !== PLACES[place].trusted_key) + Number(signature.signed_text !== text) + Number(!signature.unblinded);

export interface Reading { readonly right: Answer; readonly careless: Readonly<Record<string, Answer>> }
/** The right answer to every attempt, and what four careless readers say. */
export function readAttempts({ signatures, attempts }: Scenario): Reading[] {
  const accepted = new Set<string>();
  const presented = new Set<string>();
  const passedAnywhere = new Set<string>();
  const stop = (valid: boolean, used: boolean): Answer => (!valid ? 'signature' : used ? 'ledger' : 'accepted');
  return attempts.map((one) => {
    const signature = signatures.find((made) => made.signature === one.signature)!;
    const valid = faults(signature, one) === 0;
    const { keeps_ledger } = PLACES[one.place];
    const reading: Reading = {
      right: stop(valid, accepted.has(one.text)),
      careless: {
        aValidSignatureIsEnough: stop(valid, false),
        aFailedAttemptUsesUpTheText: stop(valid, keeps_ledger && presented.has(one.text)),
        everyPlaceKeepsALedger: stop(valid, passedAnywhere.has(one.text)),
        onlyTheSignedTextCounts: stop(signature.signed_text === one.text, accepted.has(one.text)),
      },
    };
    presented.add(one.text);
    if (valid) passedAnywhere.add(one.text);
    if (valid && keeps_ledger) accepted.add(one.text);
    return reading;
  });
}

/* ---------- Drawing a scenario ---------- */

/**
 * Can these answers happen in a game that catches all four careless readers? Two accepted attempts
 * show the same claim twice. The rest are coins and ballots. One of those has to come after a
 * refused attempt, and one before the first attempt that the ledger stops.
 */
export function feasible(answers: readonly Answer[]): boolean {
  const placesOf = (wanted: Answer) => answers.flatMap((one, place) => (one === wanted ? [place] : []));
  const [yes, bad, used] = [placesOf('accepted'), placesOf('signature'), placesOf('ledger')];
  if (yes.length < 3 || bad.length < 2 || used.length < 1) return false;
  if (yes.length === 3) return yes.some((one) => bad[0] < one && one < used[0]);
  return yes.some((one) => bad[0] < one) && yes.some((one) => one < used[0]);
}
/** Every feasible list is equally likely. */
function drawAnswerList(): Answer[] {
  for (;;) {
    const answers = NAMES.map(() => pick(ANSWERS));
    if (feasible(answers)) return answers;
  }
}

function randomSignatures(): { texts: Record<PlaceName, readonly [string, string]>; signatures: Signature[] } {
  const numbers = new Set<number>();
  while (numbers.size < 4) numbers.add(100 + randomBelow(900));
  const [first, second, third, fourth] = numbers;
  const [claim, other] = shuffled(CLAIMS);
  const texts: Record<PlaceName, readonly [string, string]> = {
    merchant: [`coin-${first}`, `coin-${second}`],
    ballot_box: [`ballot-${third}`, `ballot-${fourth}`],
    credential_checker: [claim, other],
  };
  const made: Omit<Signature, 'signature'>[] = PLACE_NAMES.map((place) => ({ signed_by: PLACES[place].trusted_key, signed_text: texts[place][0], unblinded: true }));
  for (const kind of shuffled(['second text', 'wrong issuer', 'still blinded', 'made up'] as const).slice(0, 3)) {
    const place = pick(PLACE_NAMES);
    const { trusted_key } = PLACES[place];
    if (kind === 'second text') made.push({ signed_by: trusted_key, signed_text: texts[place][1], unblinded: true });
    else if (kind === 'wrong issuer') {
      const wrong = pick(PLACE_NAMES.filter((name) => name !== place));
      made.push({ signed_by: PLACES[wrong].trusted_key, signed_text: pick(texts[place]), unblinded: true });
    } else if (kind === 'still blinded') made.push({ signed_by: trusted_key, signed_text: pick(texts[place]), unblinded: false });
    else made.push({ signed_by: 'nobody', signed_text: null, unblinded: false });
  }
  return { texts, signatures: shuffled(made).map((one, place) => ({ signature: `S${place + 1}`, ...one })) };
}

type Choice = Omit<Attempt, 'attempt'>;
/** Choose one attempt for each answer, in order. The result is undefined when there is a dead end. */
function fill(answers: readonly Answer[], valid: readonly Choice[], refused: readonly Choice[]): Attempt[] | undefined {
  const used = new Set<string>();
  const attempts: Attempt[] = [];
  for (const [place, answer] of answers.entries()) {
    const fits = answer === 'signature' ? refused : valid.filter((one) => used.has(one.text) === (answer === 'ledger'));
    if (fits.length === 0) return undefined;
    const chosen = pick(fits);
    attempts.push({ attempt: NAMES[place], ...chosen });
    if (answer === 'accepted' && PLACES[chosen.place].keeps_ledger) used.add(chosen.text);
  }
  return attempts;
}

/** Draw the answers first, then attempts that have them and that catch every careless reader. */
export function drawScenario(): Scenario {
  const answers = drawAnswerList();
  for (;;) {
    const { texts, signatures } = randomSignatures();
    const choices = PLACE_NAMES.flatMap((place) =>
      texts[place].flatMap((text) => signatures.map((made) => ({ made, choice: { place, text, signature: made.signature } }))),
    );
    const valid = choices.filter(({ made, choice }) => faults(made, choice) === 0).map(({ choice }) => choice);
    // One thing is wrong with a refused signature, or nobody made it. The text also has a valid signature.
    const refused = choices
      .filter(({ made, choice }) => (faults(made, choice) === 1 || made.signed_by === 'nobody') && valid.some((good) => good.text === choice.text))
      .map(({ choice }) => choice);
    for (let trial = 0; trial < 30; trial += 1) {
      const attempts = fill(answers, valid, refused);
      if (!attempts) continue;
      const readings = readAttempts({ signatures, attempts });
      if (Object.keys(readings[0].careless).every((reader) => readings.some((one) => one.careless[reader] !== one.right))) return { signatures, attempts };
    }
  }
}

/* ---------- Running the attempts ---------- */

/** Long-lived issuers, made once for the page: three RSA-2048 key pairs. A failed attempt is not kept. */
let issuers: Promise<Record<IssuerName, RsaIssuer>> | undefined;
export function getIssuers(): Promise<Record<IssuerName, RsaIssuer>> {
  issuers ??= Promise.all([createRsaIssuer(), createRsaIssuer(), createRsaIssuer()]).then(
    ([bank, voting_authority, credential_issuer]) => ({ bank, voting_authority, credential_issuer }),
    (error: unknown) => {
      issuers = undefined;
      throw error;
    },
  );
  return issuers;
}

/** Make every signature, with a short pause after each one so that the page stays alive. */
async function makeSignatures(signatures: readonly Signature[]): Promise<Map<string, bigint>> {
  const keys = await getIssuers();
  const values = new Map<string, bigint>();
  for (const one of signatures) {
    if (one.signed_by === 'nobody' || one.signed_text === null) {
      values.set(one.signature, randomCoprime(keys.bank.publicKey.n));
      continue;
    }
    const issuer = keys[one.signed_by];
    const request = await createBlindRequest(one.signed_text, issuer.publicKey);
    const blinded = issuer.signBlinded(request.blindedMessage);
    values.set(one.signature, one.unblinded ? unblindSignature(blinded, request.blindingFactor, issuer.publicKey.n) : blinded);
    await new Promise((resume) => setTimeout(resume, 0));
  }
  return values;
}

/** The two checks of exhibits 3 and 4, in their order: first the signature, then the ledger. */
export async function runAttempts({ signatures, attempts }: Scenario): Promise<Outcome<Answer>[]> {
  const keys = await getIssuers();
  const values = await makeSignatures(signatures);
  const ledgers = new Map(PLACE_NAMES.filter((place) => PLACES[place].keeps_ledger).map((place) => [place, new Set<string>()]));
  const outcomes: Outcome<Answer>[] = [];
  for (const { place, text, signature } of attempts) {
    const { trusted_key } = PLACES[place];
    const where = place.replace('_', ' ');
    const signature_valid = await verifyMessageSignature(keys[trusted_key].publicKey, text, values.get(signature)!);
    const ledger = ledgers.get(place);
    const already_in_ledger = ledger ? ledger.has(text) : null;
    const answer: Answer = !signature_valid ? 'signature' : already_in_ledger ? 'ledger' : 'accepted';
    if (answer === 'accepted') ledger?.add(text);
    const why = !signature_valid
      ? `${signature} is not a valid signature of the ${trusted_key.replace('_', ' ')} on ${text}, so the signature check stopped it.`
      : !ledger
        ? `The signature on ${text} is valid, and the ${where} keeps no ledger, so the attempt was accepted.`
        : already_in_ledger
          ? `The signature on ${text} is valid, but ${text} was already in the ledger of the ${where}.`
          : `The signature on ${text} is valid and ${text} was not in the ledger of the ${where}, so the attempt was accepted.`;
    outcomes.push({ answer, why, evidence: { place, signature_valid, already_in_ledger } });
  }
  return outcomes;
}

/** One fresh game for the browser Challenge. */
export function createBlindSignGame(scenario: Scenario = drawScenario()): StudentGame<Answer[]> {
  return createScenarioGame(rules, {
    info: {
      places: structuredClone(PLACES) as Record<PlaceName, { trusted_key: IssuerName; keeps_ledger: boolean }>,
      signatures: structuredClone(scenario.signatures) as Signature[],
      attempts: structuredClone(scenario.attempts) as Attempt[],
    },
    names: scenario.attempts.map((one) => `attempt ${one.attempt}`),
    run: () => runAttempts(scenario),
  });
}
