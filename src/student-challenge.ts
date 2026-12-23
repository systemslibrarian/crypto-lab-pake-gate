import { addNativeKitNotice } from "./native-kit-notice";
// The Challenge tab: two games that the student attacks with a Python program.

import "crypto-lab-hidden-bit/experiments/style.css";
import {
  mountStudentWorkspace,
  type StudentExercise,
  type StudentWorkspace,
} from "crypto-lab-hidden-bit/experiments";

import fixedWorkSolution from "../python/solutions/fixed_work.py?raw";
import legacySolution from "../python/solutions/legacy_early_exit.py?raw";
import fixedWorkStarter from "../python/starters/fixed_work.py?raw";
import legacyStarter from "../python/starters/legacy_early_exit.py?raw";
import {
  CANDIDATES,
  FIXED_ITERATIONS,
  INFO_LIMIT,
  OBSERVATION_LIMIT,
  createPasswordPartitionChallenge,
} from "./challenge/password-partition.ts";

/** The shared panel can also run JavaScript. This lab offers Python only, so this is never shown. */
const UNUSED_JAVASCRIPT = "async function attack() { return []; }";

const SIZE = CANDIDATES.length;

const SUCCESS = `Success is the share of fresh games you won. You win a game only when the password is the only candidate in your list. A program that guesses one candidate wins 1 game in ${SIZE} on average. The result is about this lab’s simulated iteration count and its list of ${SIZE} invented passwords. It says nothing about a real device.`;

const INPUT_HINT = "Return a list of candidates (list[str]), for example [\"rapid-puzzle\"]. You win only when the password of this game is in the list and nothing else is.";

const API = `def recover(oracle) -> list[str]. oracle.info() returns a dictionary with "candidates", the list of ${SIZE} passwords, and "target_address", the address of the target device. oracle.observe(address) takes a device address that you invent, for example "02:00:00:00:00:01". It returns a number: the iteration count that the target device needed for the pair of addresses.`;

const BUDGET = `oracle.observe() answers at most ${OBSERVATION_LIMIT} times in one game. oracle.info() is free, and you may call it up to ${INFO_LIMIT} times. You get one answer per game.`;

const NOTES = [
  "gives_point() in the starter runs one iteration for you. It returns True when this counter value gives a point of the curve.",
  "Both device addresses go into the hash. With a new address, the target device starts a new search, with a new count.",
  "The count is a number from the lab’s own code. No clock and no network is used. A real attacker would have to estimate the count from the response time.",
];

const RFC_LINK = {
  href: "https://doi.org/10.17487/RFC7664",
  label: "RFC 7664, section 3.2: the hunt-and-peck loop, and why it should always run a minimum number of iterations",
};
const DRAGONBLOOD_LINK = {
  href: "https://doi.org/10.1109/SP40000.2020.00031",
  label: "Dragonblood (2020): the paper with side-channel attacks on this step of Dragonfly, in WPA3 and EAP-pwd",
};

export const legacyEarlyExitExercise: StudentExercise<readonly string[]> = {
  id: "dragonblood-legacy-early-exit",
  label: "Rule out passwords with the iteration count (legacy early-exit)",
  description: "The target device stops its search at the first point. So the iteration count depends on the password.",
  inputHint: INPUT_HINT,
  apiHint: API,
  metric: { kind: "recovery", explanation: SUCCESS },
  card: {
    construction:
      "The lab’s own hunt-and-peck loop on the curve P-256. For counter 1, 2, 3 and so on, it hashes the two device addresses, the password and the counter, and turns the hash into an x-coordinate. About half of all x-coordinates belong to a point of the curve. The legacy method stops at the first one.",
    game: `Every game has a new target device with one password from a public list of ${SIZE}. Send invented addresses, observe the iteration counts, and rule out every candidate that does not fit.`,
    budget: BUDGET,
    predict: `Before you run anything, think about one address. About half of all passwords need 1 iteration, a quarter need 2, and an eighth need 3. On average, how many of the ${SIZE - 1} wrong candidates have the same count as the password? How many addresses do you need until only the password is left?`,
    notes: NOTES,
    links: [RFC_LINK, DRAGONBLOOD_LINK],
  },
  starter: UNUSED_JAVASCRIPT,
  python: { starter: legacyStarter, apiHint: API },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: legacySolution,
    title: "Keep only the candidates with the observed count",
    prediction: "Close to 100% success. By theory, fewer than 1 game in 100,000 is lost.",
    explanation: `The hunt-and-peck loop has no secret except the password. So you can run it yourself for every candidate and compare the counts. The password always fits. A wrong candidate has the same count as the password in 1 of 3 cases: 1/4 + 1/16 + 1/64 + … = 1/3. So one address leaves on average ${Math.round((SIZE - 1) / 3)} of the ${SIZE - 1} wrong candidates. A new address gives new counts, and again about a third stays. In most games 4 or 5 addresses are enough, and with ${OBSERVATION_LIMIT} addresses it is almost certain that only the password is left. The target device answered only ${OBSERVATION_LIMIT} times. You did the rest of the work on your own computer. The fixed-work method runs ${FIXED_ITERATIONS} iterations for every password, so its count shows nothing. Try it in the second exercise.`,
  },
  createGame: () => createPasswordPartitionChallenge("legacy-early-exit"),
};

export const fixedWorkExercise: StudentExercise<readonly string[]> = {
  id: "dragonblood-fixed-work",
  label: "Try the same attack on the fixed-work method",
  description: `The target device now always runs ${FIXED_ITERATIONS} iterations, even after it has found a point.`,
  inputHint: INPUT_HINT,
  apiHint: API,
  metric: { kind: "recovery", explanation: SUCCESS },
  card: {
    construction: `The same loop, the same hash and the same curve, but with the lab’s fixed-work method. The loop keeps the first point that it finds and goes on until counter ${FIXED_ITERATIONS}.`,
    game: "Find the password of the target device, as before. You win when the password is the only candidate in your list.",
    budget: BUDGET,
    predict: `Before you run anything, decide what your program from the first exercise will return here. Then decide how often the best possible program can win in ${SIZE} games.`,
    notes: NOTES,
    links: [
      {
        href: RFC_LINK.href,
        label: "RFC 7664, section 3.2: why the loop should run a minimum number of iterations, and section 4: at least 40 iterations, and the chance of one guess",
      },
    ],
  },
  starter: UNUSED_JAVASCRIPT,
  python: { starter: fixedWorkStarter, apiHint: API },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: fixedWorkSolution,
    title: "The same attack rules out no candidate, so only a guess is left",
    prediction: `About 1 of ${SIZE} games is won: 1% success. In 10 games you will usually see 0 wins.`,
    explanation: `Every password now has the count ${FIXED_ITERATIONS}. So every candidate fits, and the count rules out none of them. All ${SIZE} passwords stay equally likely, and no program can win more often than a guess. The program from the first exercise returns an empty list here, because it still expects a small count. Fixed work has a price: the target device always runs ${FIXED_ITERATIONS} iterations, but the legacy method needs only 2 on average. It also hides only this one signal. The time of a single iteration can still depend on the password. The exhibit “Dragonblood side-channel” names more signals that can stay.`,
  },
  createGame: () => createPasswordPartitionChallenge("fixed-work"),
};

const QUICK_REFERENCE =
  "Keep the name <code>recover</code> and its parameter <code>oracle</code>. <code>recover(oracle)</code> returns a list of candidates as text (<code>list[str]</code>), not bytes. For one candidate, write <code>return [password]</code>.";

export function mountPakeGateChallenge(panel: HTMLElement): StudentWorkspace {
  panel.classList.add("student-workspace");
  return mountStudentWorkspace(panel, {
    exercises: [legacyEarlyExitExercise, fixedWorkExercise],
    kind: "Recover",
    level: "Advanced",
    heading: "Challenge",
    kicker: "STUDENT-WRITTEN PYTHON",
    goal: "Find the password of a device from its hunt-and-peck iteration counts, and then find out why the fixed-work method stops this attack.",
    intro:
      "Dragonfly turns a password into a point of an elliptic curve. It tries counter 1, 2, 3 and so on until one of them gives a point. This search is called hunt-and-peck, and the number of tries is the iteration count. The count depends on the password, and your Python program uses this to rule out passwords. To see the counts of six passwords first, press “Go deeper” in the SRP-6a tab, open the Dragonfly tab and press “Dragonblood side-channel”.",
    rules: `Every game invents a new target device with a new address and gives it one password from the public list of ${SIZE}. Every password is equally likely. Your program returns the candidates that are left. You win when the password is in this list and nothing else is, so the whole list loses and an empty list loses. An exception, a wrong return type, a text that is not a candidate, the same candidate twice, a wrong address, too many calls or a timeout stops the run as an error. It is never counted as a win.`,
    runtimeHint:
      "Every game starts your program again from the beginning, with a new target device. Your Python and the lab’s own hunt-and-peck code both run inside this page. A program that needs more than 4 seconds for one game is stopped, and the next run starts clean.",
    traceHint:
      "This shows each address that your program sent, the iteration count that it received, and the password. The password appears only here, after your program has returned its answer.",
    languages: ["python"],
    classroom: {
      title: "A classroom experiment",
      steps: [
        "Open the exhibit “Dragonblood side-channel” and write down the legacy iteration count of every password. Which passwords have the same count?",
        "Write a program that observes one address, and print how many candidates are left. Run it several times and compare the numbers with your prediction.",
        "Write the full attack for the first exercise. Print how many candidates are left after each address, and find out how many addresses you need.",
        "Change your program so that it sends the same address every time. Explain why it now loses almost every game.",
        "Run the full attack in the second exercise. Explain the empty list, and explain why no program can do better than a guess there.",
      ],
      handIn:
        "Export the result after each exercise, because one file holds only the last run. Hand in your program, both files and your answers to the last two steps.",
    },
    defaultTrials: 10,
    maxTrials: 100,
    pythonKit: { href: "pake-gate-python-kit.zip", label: "Download the Python kit" },
    exportFilename: "pake-gate-challenge.json",
    onMount: (mounted) => {
      addNativeKitNotice(mounted);
      // The shared quick reference says that recover() returns bytes. Here it returns a list of text.
      for (const item of mounted.querySelectorAll("#student-python-reference li")) {
        const text = item.textContent ?? "";
        if (text.includes("returns bytes")) item.innerHTML = QUICK_REFERENCE;
        else if (text.includes("byte format on the card")) item.remove();
      }
    },
  });
}
