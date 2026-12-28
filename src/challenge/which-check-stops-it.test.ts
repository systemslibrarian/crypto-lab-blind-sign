import { beforeAll, describe, expect, it } from 'vitest';

import fixture from '../../python/fixtures/attempts.json';
import { createBlindSignGame, drawScenario, feasible, getIssuers, readAttempts, rules, runAttempts, type Answer, type Attempt, type Scenario, type Signature } from './which-check-stops-it';

/** Scenarios with answers worked out by hand. The Python kit reproduces the same file. */
const byHand = fixture.scenarios.map((one) => ({
  why: one.why,
  scenario: { signatures: one.signatures as Signature[], attempts: one.attempts as Attempt[] } satisfies Scenario,
  answers: one.outcomes as Answer[],
}));

type Info = Scenario & { places: Record<string, { trusted_key: string; keeps_ledger: boolean }> };
/** A student's program, written again here. It reads only what the game hands out. */
function judge({ places, signatures, attempts }: Info, asksTheLedger = true): Answer[] {
  const seen: Record<string, string[]> = {};
  return attempts.map(({ place, text, signature }) => {
    const { trusted_key, keeps_ledger } = places[place];
    const made = signatures.filter((one) => one.signature === signature)[0];
    if (!(made.unblinded && made.signed_by === trusted_key && made.signed_text === text)) return 'signature';
    if (!keeps_ledger) return 'accepted';
    const ledger = (seen[place] ??= []);
    if (asksTheLedger && ledger.includes(text)) return 'ledger';
    ledger.push(text);
    return 'accepted';
  });
}
const placesOf = async (): Promise<Info['places']> => ((await createBlindSignGame(byHand[0].scenario).oracles.info(null)) as unknown as Info).places;

describe('Which check stops it Challenge', () => {
  beforeAll(async () => {
    await getIssuers(); // Three RSA-2048 key pairs. Finding the primes takes a different time on every run.
  }, 60_000);

  it('reproduces every attempt that was worked out by hand, with real blind signatures', async () => {
    expect(byHand).toHaveLength(3);
    const places = await placesOf();
    for (const { why, scenario, answers } of byHand) {
      expect((await runAttempts(scenario)).map((one) => one.answer), why).toEqual(answers);
      expect(judge({ places, ...scenario }), why).toEqual(answers);
      expect(readAttempts(scenario).map((one) => one.right), why).toEqual(answers);
    }
  });

  it('gives the program the places, signatures and attempts, and accepts three words only', async () => {
    const { scenario } = byHand[1];
    expect(await createBlindSignGame(scenario).oracles.info(null)).toEqual({
      places: {
        merchant: { trusted_key: 'bank', keeps_ledger: true },
        ballot_box: { trusted_key: 'voting_authority', keeps_ledger: true },
        credential_checker: { trusted_key: 'credential_issuer', keeps_ledger: false },
      },
      ...scenario,
    });
    expect(rules.read('ledger', 1)).toBe('ledger');
    for (const item of ['Accepted', '', true, 1, null, ['ledger']]) expect(() => rules.read(item, 4)).toThrow(/^Item 4 of your list is not one of the three answers/);
  });

  it('is won in fresh games by asking both checks, and never by asking the signature only', async () => {
    for (let trial = 0; trial < 5; trial += 1) {
      const scenario = drawScenario();
      const game = createBlindSignGame(scenario);
      const info = (await game.oracles.info(null)) as unknown as Info;
      expect(await game.finish(game.parseResult(judge(info)))).toMatchObject({ won: true, title: 'All 8 predictions are right' });
      const careless = createBlindSignGame(scenario);
      const lost = await careless.finish(careless.parseResult(judge(info, false)));
      expect(lost.won).toBe(false);
      expect(lost.detail).toMatch(/^Your program predicted that it is accepted\. The signature on (.+) is valid, but \1 was already in the ledger of the (merchant|ballot box)\./);
    }
  }, 30_000);

  it('draws only feasible lists of answers, and all four careless rules fail every time', async () => {
    // Count the feasible lists: every one of the 3^8 lists, once.
    const words = ['accepted', 'signature', 'ledger'] as const;
    const all = Array.from({ length: 3 ** 8 }, (_, code) => Array.from({ length: 8 }, (_unused, place) => words[Math.floor(code / 3 ** place) % 3]));
    expect(all.filter(feasible)).toHaveLength(1044);
    const places = await placesOf();
    const lists = new Set<string>();
    for (let draw = 0; draw < 1000; draw += 1) {
      const scenario = drawScenario();
      const readings = readAttempts(scenario);
      const right = readings.map((one) => one.right);
      expect(judge({ places, ...scenario })).toEqual(right);
      expect(feasible(right)).toBe(true);
      expect(Object.keys(readings[0].careless)).toHaveLength(4);
      for (const reader of Object.keys(readings[0].careless)) expect(readings.map((one) => one.careless[reader]), reader).not.toEqual(right);
      lists.add(right.join());
    }
    // With 1,044 equally likely lists, 1,000 draws show about 640 different ones.
    expect(lists.size).toBeGreaterThan(560);
  }, 30_000);

  it('says which check decided and why', async () => {
    const whys = (await runAttempts(byHand[0].scenario)).map((one) => one.why);
    expect(whys.slice(0, 3)).toEqual([
      'The signature on coin-111 is valid and coin-111 was not in the ledger of the merchant, so the attempt was accepted.',
      'The signature on coin-111 is valid, but coin-111 was already in the ledger of the merchant.',
      expect.stringMatching(/^S\d is not a valid signature of the bank on coin-\d+, so the signature check stopped it\.$/),
    ]);
    expect(whys.at(-1)).toBe('The signature on over18=true is valid, and the credential checker keeps no ledger, so the attempt was accepted.');
  });
});
