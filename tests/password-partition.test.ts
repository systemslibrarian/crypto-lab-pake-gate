import { describe, expect, it, vi } from "vitest";
import type { StudentGame, StudentOutcome } from "crypto-lab-hidden-bit/experiments";

import fixture from "../python/fixtures/dragonblood.json";
import {
  CANDIDATES,
  FIXED_ITERATIONS,
  FIXED_REPLY_MS,
  INFO_LIMIT,
  OBSERVATION_LIMIT,
  countIterations,
  createPasswordPartitionChallenge,
  evaluateCandidates,
  explainCandidates,
  randomPlan,
  type GamePlan,
  type Observation,
} from "../src/challenge/password-partition";
import { fixedWork, legacyEarlyExit, type SideChannelModel } from "../src/pake/dragonblood";
import { makePassword } from "../src/pake/factories";
import { DRAGONBLOOD_FIXED_WORK_CAP } from "../src/ui/model";

type Game = StudentGame<readonly string[]>;
const LEGACY: SideChannelModel = "legacy-early-exit";
const FIXED: SideChannelModel = "fixed-work";
const PLAN: GamePlan = { targetAddress: fixture.game.target_address, password: fixture.game.password };
const OTHERS = CANDIDATES.filter((word) => word !== PLAN.password);
const address = (number: number): string => `02:00:00:00:00:${number.toString(16).padStart(2, "0")}`;

const info = async (game: Game) =>
  (await game.oracles.info!([])) as { candidates: string[]; target_address: string };
const observe = async (game: Game, value: unknown): Promise<number> => (await game.oracles.observe!(value)) as number;
const finish = async (game: Game, raw: unknown): Promise<StudentOutcome> => game.finish(game.parseResult(raw));

/** The attack: keep the candidates whose own count, for the address that was sent, is the observed count. */
async function attack(
  game: Game,
  { observations = OBSERVATION_LIMIT, send = address, assume = send, model = LEGACY }: {
    observations?: number;
    send?: (number: number) => string;
    assume?: (number: number) => string;
    model?: SideChannelModel;
  } = {},
): Promise<string[]> {
  const { candidates, target_address: target } = await info(game);
  let remaining = candidates;
  for (let number = 0; number < observations; number += 1) {
    const observed = await observe(game, send(number));
    remaining = remaining.filter((word) => (model === LEGACY
      ? legacyEarlyExit(target, assume(number), makePassword(word)).modeledIterations
      : FIXED_ITERATIONS) === observed);
  }
  return remaining;
}

describe("the password partition game", () => {
  it("pins the list, the limits and what info() gives away", async () => {
    expect(CANDIDATES).toHaveLength(100);
    expect(new Set(CANDIDATES).size).toBe(100);
    for (const word of CANDIDATES) expect(word).toMatch(/^[a-z]+-[a-z]+$/);
    expect([OBSERVATION_LIMIT, INFO_LIMIT, FIXED_ITERATIONS, FIXED_REPLY_MS]).toEqual([16, 8, 40, 25]);
    expect(FIXED_ITERATIONS).toBe(DRAGONBLOOD_FIXED_WORK_CAP);
    for (const model of [LEGACY, FIXED]) {
      const game = createPasswordPartitionChallenge(model, { plan: PLAN });
      expect(Object.keys(game.oracles)).toEqual(["info", "observe"]);
      const first = await info(game);
      expect(first).toEqual({ candidates: CANDIDATES, target_address: PLAN.targetAddress });
      expect(await info(game)).toEqual(first);
    }
  });

  it("gives the counts that OpenSSL gives, for every candidate and for larger and smaller addresses", () => {
    for (const [sent, counts] of Object.entries(fixture.counts_for_every_candidate.table)) {
      expect(CANDIDATES.map((password) => countIterations(LEGACY, { ...PLAN, password }, sent)), sent).toEqual(counts);
    }
    const other = { targetAddress: fixture.other_target.target_address, password: fixture.other_target.password };
    for (const [sent, count] of Object.entries(fixture.other_target.counts)) {
      expect(countIterations(LEGACY, other, sent), sent).toBe(count);
    }
    const one = fixture.one_password;
    const scan = fixedWork(one.target_address, one.address, makePassword(one.password), FIXED_ITERATIONS);
    expect(scan.firstValidAt).toBe(one.counters_with_a_point[0]);
  });

  it("observes the same counts through the oracle, and 40 for every password with the fixed-work method", async () => {
    const legacy = createPasswordPartitionChallenge(LEGACY, { plan: PLAN });
    const fixed = createPasswordPartitionChallenge(FIXED, { plan: PLAN });
    for (const step of fixture.game.steps) {
      expect(await observe(legacy, step.address)).toBe(step.count);
      expect(await observe(fixed, step.address)).toBe(FIXED_ITERATIONS);
    }
    for (const password of CANDIDATES.slice(0, 20)) {
      expect(countIterations(FIXED, { ...PLAN, password }, address(0))).toBe(FIXED_ITERATIONS);
    }
  });

  it("leaves the candidates that the outside tool leaves, step by step", async () => {
    for (const [index, step] of fixture.game.steps.entries()) {
      const game = createPasswordPartitionChallenge(LEGACY, { plan: PLAN });
      expect(await attack(game, { observations: index + 1 })).toEqual(step.candidates_left);
    }
  });

  it("is won by the attack in fresh games, and not when the program calculates with another address", async () => {
    for (let round = 0; round < 3; round += 1) {
      const game = createPasswordPartitionChallenge(LEGACY);
      const outcome = await finish(game, await attack(game));
      expect([outcome.won, outcome.title]).toEqual([true, "Only the password is left"]);

      // The control forgets that the count depends on the address. Some candidate is left in fewer than 1 of 60,000 games.
      const control = createPasswordPartitionChallenge(LEGACY);
      const lost = await finish(control, await attack(control, { assume: () => "02:00:00:00:00:ff" }));
      expect([lost.won, lost.title]).toEqual([false, "No candidate is left"]);
    }
  });

  it("gives nothing new when the program sends the same address again", async () => {
    const once = await attack(createPasswordPartitionChallenge(LEGACY, { plan: PLAN }), { observations: 1 });
    const game = createPasswordPartitionChallenge(LEGACY, { plan: PLAN });
    const again = await attack(game, { send: () => address(0) });
    expect(again).toEqual(once);
    expect(again).toHaveLength(19);
    const outcome = await finish(game, again);
    expect([outcome.won, outcome.title]).toEqual([false, "Too many candidates are left"]);
    expect(outcome.detail).toContain("Candidates in your list: 19. Observations: 16. Different addresses: 1.");
  });

  it("rules out no candidate with the fixed-work method, and the first program rules out all of them", async () => {
    const same = createPasswordPartitionChallenge(FIXED);
    const none = await finish(same, await attack(same, { observations: 3 }));
    expect([none.won, none.title]).toEqual([false, "No candidate is left"]);

    const adapted = createPasswordPartitionChallenge(FIXED);
    const all = await attack(adapted, { observations: 3, model: FIXED });
    expect(all).toEqual(CANDIDATES);
    const outcome = await finish(adapted, all);
    expect([outcome.won, outcome.title]).toEqual([false, "Too many candidates are left"]);
  });

  it("sends every fixed-work reply after the same time", async () => {
    const game = createPasswordPartitionChallenge(FIXED, { plan: PLAN });
    const times: number[] = [];
    for (let number = 0; number < 5; number += 1) {
      const started = performance.now();
      await observe(game, address(number));
      times.push(performance.now() - started);
    }
    expect(Math.min(...times)).toBeGreaterThanOrEqual(FIXED_REPLY_MS - 0.5);
  });

  it("counts the time of a fixed-work reply from its start, however long the work takes", async () => {
    // A clock that moves only when somebody reads it, or while the target device works.
    let now = 0;
    const clock = vi.spyOn(performance, "now").mockImplementation(() => (now += 0.25));
    try {
      for (const work of [1, 8, 20]) {
        const plan: GamePlan = {
          targetAddress: PLAN.targetAddress,
          get password() { now += work; return PLAN.password; },
        };
        const game = createPasswordPartitionChallenge(FIXED, { plan });
        const before = now;
        await observe(game, address(0));
        expect(now - before).toBeGreaterThanOrEqual(FIXED_REPLY_MS);
        expect(now - before).toBeLessThan(FIXED_REPLY_MS + 1);
      }
    } finally {
      clock.mockRestore();
    }
  });

  it("gives every password of the list the same chance", () => {
    // One random byte picks the password. 200 to 255 are drawn again: they would favour the first passwords.
    const draws = [200, 255, 7, 199];
    const random = vi.spyOn(crypto, "getRandomValues").mockImplementation((array) => {
      if (array instanceof Uint8Array && array.length === 1) array[0] = draws.shift()!;
      return array;
    });
    try {
      expect(randomPlan().password).toBe(CANDIDATES[7]);
      expect(randomPlan().password).toBe(CANDIDATES[99]);
      expect(draws).toEqual([]);
    } finally {
      random.mockRestore();
    }
  });

  it("invents a new target and a new password for every game", async () => {
    const plans = Array.from({ length: 400 }, () => randomPlan());
    for (const plan of plans) {
      expect(plan.targetAddress).toMatch(/^02(:[0-9a-f]{2}){5}$/);
      expect(CANDIDATES).toContain(plan.password);
    }
    expect(new Set(plans.map((plan) => plan.targetAddress)).size).toBe(400);
    // 400 draws from 100 passwords leave about 1.8 of them out. Fewer than 80 different ones never happens by chance.
    const passwords = new Set(plans.map((plan) => plan.password));
    expect(passwords.size).toBeGreaterThan(80);
    expect(plans.some((plan) => CANDIDATES.indexOf(plan.password) >= 90)).toBe(true);
    // The game itself uses such a plan. 12 games with the same password happen once in 100^11 cases.
    const games = await Promise.all(Array.from({ length: 12 }, async () => {
      const game = createPasswordPartitionChallenge(LEGACY);
      const { target_address: target } = await info(game);
      const record = (await finish(game, [])).record as { password: string; target_address: string };
      expect(record.target_address).toBe(target);
      return record;
    }));
    expect(new Set(games.map((game) => game.target_address)).size).toBe(12);
    expect(new Set(games.map((game) => game.password)).size).toBeGreaterThan(1);
  });

  it("needs the password in the list and nothing else in it, each on its own", () => {
    const { password } = PLAN;
    const rows: [string[], boolean, boolean][] = [
      [[password], true, true],
      [[password, OTHERS[0]!], true, false],
      [[OTHERS[0]!], false, true],
      [[], false, false],
      [[...CANDIDATES], true, false],
      [OTHERS, false, false],
    ];
    for (const [answer, containsPassword, onlyOne] of rows) {
      expect(evaluateCandidates(answer, password)).toEqual({ containsPassword, onlyOne, won: containsPassword && onlyOne });
    }
  });

  it("explains every result in plain words", () => {
    const seen: Observation[] = [{ address: address(1), count: 2 }, { address: address(1), count: 2 }, { address: address(2), count: 1 }];
    const say = (answer: string[], model: SideChannelModel = LEGACY) => explainCandidates(answer, model, PLAN, seen);
    const counts = "Observations: 3. Different addresses: 2.";
    const note = "The fixed-work method runs 40 iterations for every password, so its count rules out no candidate. ";
    expect(say([PLAN.password])).toEqual({
      title: "Only the password is left",
      detail: `“rusty-hammer” is the password of the target device. ${counts}`,
    });
    expect(say([PLAN.password], FIXED)).toEqual({
      title: "The guess was right",
      detail: `“rusty-hammer” is the password of the target device. ${note}So this was luck: a guess is right in about 1 of 100 games. ${counts}`,
    });
    for (const [model, extra] of [[LEGACY, ""], [FIXED, note]] as const) {
      expect(say([], model)).toEqual({
        title: "No candidate is left",
        detail: `Your program ruled out every candidate, so it also ruled out the password “rusty-hammer”. The password always fits its own counts, so look at how your program calculates a count. ${extra}${counts}`,
      });
      expect(say(OTHERS.slice(0, 2), model)).toEqual({
        title: "The password is not in your list",
        detail: `The password was “rusty-hammer”, but it is not in your list. Candidates in your list: 2. ${extra}${counts}`,
      });
      expect(say([...CANDIDATES], model)).toEqual({
        title: "Too many candidates are left",
        detail: `The password is in your list, but it must be the only one there. Candidates in your list: 100. ${extra}${counts}`,
      });
    }
  });

  it("stops the game when the answer is not a list of candidates", () => {
    const { parseResult } = createPasswordPartitionChallenge(LEGACY, { plan: PLAN });
    expect(parseResult([])).toEqual([]);
    expect(parseResult([...CANDIDATES])).toEqual(CANDIDATES);
    expect(() => parseResult(PLAN.password)).toThrow("it returned one text. Put the text into a list: return [password].");
    for (const wrong of [7, true, new Uint8Array(3), { password: PLAN.password }]) {
      expect(() => parseResult(wrong)).toThrow("must return a list of candidates (list[str]), for example return remaining.");
    }
    for (const wrong of [[1], [null], ["password"], ["Rusty-hammer"], [""], [PLAN.password, "nobody"], [[PLAN.password]]]) {
      expect(() => parseResult(wrong)).toThrow("Every item of the returned list must be a candidate");
    }
    expect(() => parseResult([PLAN.password, OTHERS[0], PLAN.password])).toThrow("the same candidate twice");
  });

  it("stops the game at a wrong address, an argument to info() or too many calls", async () => {
    const fresh = () => createPasswordPartitionChallenge(LEGACY, { plan: PLAN });
    const wrong = [[], [address(1), address(2)], 5, null, new Uint8Array(6), "", "02:00:00:00:00", `${address(1)}:01`, `x${address(1)}`,
      `${address(1)}\n`, "02-00-00-00-00-01", "02:00:00:00:00:0G", "02:00:00:00:00:AB", "2:0:0:0:0:1", "alice@example"];
    for (const value of wrong) {
      const game = fresh();
      await expect(observe(game, value), String(value)).rejects.toThrow("needs one device address as text");
      // The first broken rule ends the game, even when the program catches the error.
      await expect(observe(game, address(1))).rejects.toThrow("This game has ended");
      await expect(finish(game, [PLAN.password])).rejects.toThrow("This game has ended");
    }
    for (const value of ["please", ["a", "b"], null, new Uint8Array(0), {}]) {
      await expect(fresh().oracles.info!(value)).rejects.toThrow("nothing between the parentheses");
    }
    const reader = fresh();
    for (let call = 0; call < 8; call += 1) await info(reader);
    await expect(info(reader)).rejects.toThrow("at most 8 calls");
    const observer = fresh();
    for (let call = 0; call < 16; call += 1) await observe(observer, address(call));
    await expect(observe(observer, address(16))).rejects.toThrow("this game allows 16 oracle calls, and your program made call number 17");
  });

  it("returns a record and the transcript after the game, and accepts one answer only", async () => {
    const game = createPasswordPartitionChallenge(LEGACY, { plan: PLAN });
    await info(game);
    await observe(game, address(0));
    await observe(game, address(1));
    const answer = [OTHERS[0]!, PLAN.password];
    const outcome = await finish(game, answer);
    expect(outcome.won).toBe(false);
    expect(outcome.record).toEqual({
      exercise: LEGACY,
      target_address: PLAN.targetAddress,
      password: PLAN.password,
      candidates_left: answer,
      contains_password: true,
      only_one_left: false,
      observations: [{ address: address(0), count: 2 }, { address: address(1), count: 1 }],
    });
    expect(outcome.queries.map((query) => query.method)).toEqual(["info (public)", "observe", "observe"]);
    expect(outcome.queries[1]).toMatchObject({ input: address(0), output: "2" });
    await expect(finish(game, answer)).rejects.toThrow("This game has ended");
  });

  it("uses the lab's own functions for both methods", () => {
    for (const password of CANDIDATES.slice(0, 5)) {
      const secret = makePassword(password);
      const plan = { ...PLAN, password };
      expect(countIterations(LEGACY, plan, address(3))).toBe(legacyEarlyExit(PLAN.targetAddress, address(3), secret).firstValidAt);
      expect(countIterations(FIXED, plan, address(3))).toBe(fixedWork(PLAN.targetAddress, address(3), secret, 40).iterationsPerformed);
    }
  });
});
