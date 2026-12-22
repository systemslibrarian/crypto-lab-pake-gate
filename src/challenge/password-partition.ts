/**
 * Challenge game: rule out password candidates with the hunt-and-peck iteration count.
 *
 * Every game invents a target device and gives it one password from a public list of 100. The
 * student's program sends invented device addresses. For each address it receives the iteration
 * count that the target device needed to turn the password into a curve point. That number is
 * counted by the lab's own functions legacyEarlyExit() and fixedWork(). It is never a time.
 * The program returns the candidates that are left, and it wins when only the password is left.
 */

import {
  createBudgetedGame,
  type KitJudgement,
  type StudentGame,
  type WireValue,
} from "crypto-lab-hidden-bit/experiments";

import wordList from "../../python/wordlist.txt?raw";
import { fixedWork, legacyEarlyExit, type SideChannelModel } from "../pake/dragonblood.ts";
import { makePassword } from "../pake/factories.ts";
import { DRAGONBLOOD_FIXED_WORK_CAP } from "../ui/model.ts";

/** Every password in the game is one of these. The Python kit reads the same file. */
export const CANDIDATES: readonly string[] = wordList.trim().split(/\r?\n/);
/** Iteration counts that a program may observe in one game. */
export const OBSERVATION_LIMIT = 16;
/** `oracle.info()` is free and always returns the same values within one game. */
export const INFO_LIMIT = 8;
/** The iteration count of the fixed-work method, the same number as in the Dragonblood panel. */
export const FIXED_ITERATIONS = DRAGONBLOOD_FIXED_WORK_CAP;
/**
 * Every fixed-work reply takes this long. The lab's fixed-work loop skips one calculation after the
 * first point, so its real running time still differs a little from password to password. This
 * game is about the simulated count only, so a stopwatch in the student's program must not help.
 */
export const FIXED_REPLY_MS = 25;

const ADDRESS = /^[0-9a-f]{2}(?::[0-9a-f]{2}){5}$/;

/** The random choices of one game. */
export interface GamePlan {
  readonly targetAddress: string;
  readonly password: string;
}

export interface Observation {
  readonly address: string;
  readonly count: number;
}

export interface PartitionResult {
  /** First win condition: the password of this game is in the returned list. */
  readonly containsPassword: boolean;
  /** Second win condition: the returned list has one candidate and no more. */
  readonly onlyOne: boolean;
  readonly won: boolean;
}

/** A whole number from 0 to size - 1. Every value is equally likely (size is at most 256). */
function randomIndex(size: number): number {
  const usable = 256 - (256 % size);
  for (;;) {
    const byte = crypto.getRandomValues(new Uint8Array(1))[0]!;
    if (byte < usable) return byte % size;
  }
}

/** A new target device: an invented address and one password from the list. */
export function randomPlan(): GamePlan {
  const tail = Array.from(crypto.getRandomValues(new Uint8Array(5)), (byte) => byte.toString(16).padStart(2, "0"));
  return {
    // The first byte 02 marks an address that somebody chose, not one that a manufacturer gave out.
    targetAddress: ["02", ...tail].join(":"),
    password: CANDIDATES[randomIndex(CANDIDATES.length)]!,
  };
}

/** The iteration count of the target device for one address, counted by the lab's own code. */
export function countIterations(model: SideChannelModel, plan: GamePlan, address: string): number {
  const password = makePassword(plan.password);
  return model === "legacy-early-exit"
    ? legacyEarlyExit(plan.targetAddress, address, password).modeledIterations
    : fixedWork(plan.targetAddress, address, password, FIXED_ITERATIONS).iterationsPerformed;
}

/** State each win condition separately. */
export function evaluateCandidates(answer: readonly string[], password: string): PartitionResult {
  const containsPassword = answer.includes(password);
  const onlyOne = answer.length === 1;
  return { containsPassword, onlyOne, won: containsPassword && onlyOne };
}

/** Say what happened in plain words, naming the first condition that failed. */
export function explainCandidates(
  answer: readonly string[],
  model: SideChannelModel,
  plan: GamePlan,
  observations: readonly Observation[],
): { readonly title: string; readonly detail: string } {
  const { password } = plan;
  const result = evaluateCandidates(answer, password);
  const addresses = new Set(observations.map((entry) => entry.address)).size;
  const seen = `Observations: ${observations.length}. Different addresses: ${addresses}.`;
  const note = model === "fixed-work"
    ? `The fixed-work method runs ${FIXED_ITERATIONS} iterations for every password, so its count rules out no candidate. `
    : "";
  if (result.won) {
    return model === "fixed-work"
      ? {
          title: "The guess was right",
          detail: `“${password}” is the password of the target device. ${note}So this was luck: a guess is right in about 1 of ${CANDIDATES.length} games. ${seen}`,
        }
      : { title: "Only the password is left", detail: `“${password}” is the password of the target device. ${seen}` };
  }
  if (answer.length === 0) {
    return {
      title: "No candidate is left",
      detail: `Your program ruled out every candidate, so it also ruled out the password “${password}”. The password always fits its own counts, so look at how your program calculates a count. ${note}${seen}`,
    };
  }
  if (!result.containsPassword) {
    return {
      title: "The password is not in your list",
      detail: `The password was “${password}”, but it is not in your list. Candidates in your list: ${answer.length}. ${note}${seen}`,
    };
  }
  return {
    title: "Too many candidates are left",
    detail: `The password is in your list, but it must be the only one there. Candidates in your list: ${answer.length}. ${note}${seen}`,
  };
}

/** Wait until this moment on the page's clock. A timer would be slowed down while the tab is in the background. */
function waitUntil(moment: number): void {
  while (performance.now() < moment);
}

function readAddress(argument: unknown): string {
  if (typeof argument !== "string" || !ADDRESS.test(argument)) {
    throw new Error('oracle.observe needs one device address as text, for example "02:00:00:00:00:01". An address has six pairs of characters with a colon between the pairs. Each character is a digit 0-9 or a small letter a-f.');
  }
  return argument;
}

function readAnswer(raw: unknown): readonly string[] {
  if (typeof raw === "string") {
    throw new Error("recover(oracle) must return a list of candidates (list[str]), but it returned one text. Put the text into a list: return [password].");
  }
  if (!Array.isArray(raw)) {
    throw new Error("recover(oracle) must return a list of candidates (list[str]), for example return remaining.");
  }
  const answer: string[] = [];
  for (const item of raw as readonly unknown[]) {
    if (typeof item !== "string" || !CANDIDATES.includes(item)) {
      throw new Error('Every item of the returned list must be a candidate, written exactly as in oracle.info()["candidates"].');
    }
    if (answer.includes(item)) throw new Error("The returned list has the same candidate twice.");
    answer.push(item);
  }
  return answer;
}

export interface PasswordPartitionOptions {
  /** Fixed choices for tests. Real games always make new random ones. */
  readonly plan?: GamePlan;
}

/** One fresh game for the browser Challenge. */
export function createPasswordPartitionChallenge(
  model: SideChannelModel,
  options: PasswordPartitionOptions = {},
): StudentGame<readonly string[]> {
  const plan = options.plan ?? randomPlan();

  return createBudgetedGame<readonly string[]>({
    budget: OBSERVATION_LIMIT,
    publicLimit: INFO_LIMIT,
    methods: {
      info: {
        counted: false,
        run(argument: unknown): WireValue {
          if (!Array.isArray(argument) || argument.length !== 0) {
            throw new Error("Call oracle.info() with nothing between the parentheses.");
          }
          return { candidates: CANDIDATES, target_address: plan.targetAddress };
        },
      },
      observe: {
        counted: true,
        run(argument: unknown): WireValue {
          const address = readAddress(argument);
          const started = performance.now();
          const count = countIterations(model, plan, address);
          if (model === "fixed-work") waitUntil(started + FIXED_REPLY_MS);
          return count;
        },
      },
    },
    parseResult: readAnswer,
    judge(answer, log): KitJudgement {
      const observations = log
        .filter((entry) => entry.method === "observe")
        .map((entry) => ({ address: entry.input as string, count: entry.output as number }));
      const result = evaluateCandidates(answer, plan.password);
      return {
        won: result.won,
        ...explainCandidates(answer, model, plan, observations),
        record: {
          exercise: model,
          target_address: plan.targetAddress,
          password: plan.password,
          candidates_left: answer,
          contains_password: result.containsPassword,
          only_one_left: result.onlyOne,
          observations: observations.map((seen) => ({ ...seen })),
        },
      };
    },
  });
}
