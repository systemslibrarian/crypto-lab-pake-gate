/**
 * One deliberate mistake per entry, in the code that decides who wins the Challenge.
 * check-challenge-mutations.mjs applies them one at a time and requires the named test to fail.
 */
export const sourceFile = 'src/challenge/password-partition.ts';
export const testFile = 'tests/password-partition.test.ts';

const contract = 'pins the list, the limits and what info() gives away';
const outside = 'gives the counts that OpenSSL gives, for every candidate and for larger and smaller addresses';
const observed = 'observes the same counts through the oracle, and 40 for every password with the fixed-work method';
const reply = 'sends every fixed-work reply after the same time';
const clock = 'counts the time of a fixed-work reply from its start, however long the work takes';
const fresh = 'invents a new target and a new password for every game';
const equal = 'gives every password of the list the same chance';
const attack = 'is won by the attack in fresh games, and not when the program calculates with another address';
const fixed = 'rules out no candidate with the fixed-work method, and the first program rules out all of them';
const conditions = 'needs the password in the list and nothing else in it, each on its own';
const words = 'explains every result in plain words';
const answers = 'stops the game when the answer is not a list of candidates';
const calls = 'stops the game at a wrong address, an argument to info() or too many calls';
const record = 'returns a record and the transcript after the game, and accepts one answer only';

export const mutations = [
  // The win condition: the password is left, and nothing else is.
  { name: 'the password may be missing', owner: conditions,
    before: 'const containsPassword = answer.includes(password);', after: 'const containsPassword = answer.length > 0;' },
  { name: 'the whole list wins', owner: conditions,
    before: 'const onlyOne = answer.length === 1;', after: 'const onlyOne = answer.length >= 1;' },
  { name: 'two candidates are still enough', owner: conditions,
    before: 'const onlyOne = answer.length === 1;', after: 'const onlyOne = answer.length <= 2;' },
  { name: 'one condition is enough', owner: conditions,
    before: 'won: containsPassword && onlyOne', after: 'won: containsPassword || onlyOne' },
  { name: 'only the first condition counts', owner: conditions,
    before: 'won: containsPassword && onlyOne', after: 'won: containsPassword' },
  { name: 'only the second condition counts', owner: conditions,
    before: 'won: containsPassword && onlyOne', after: 'won: onlyOne' },
  { name: 'every finished game is a win', owner: record,
    before: 'won: result.won,', after: 'won: true,' },
  { name: 'no game is a win', owner: attack,
    before: 'won: result.won,', after: 'won: false,' },
  { name: 'the answer is compared with another password', owner: attack,
    before: 'const result = evaluateCandidates(answer, plan.password);',
    after: 'const result = evaluateCandidates(answer, CANDIDATES[(CANDIDATES.indexOf(plan.password) + 1) % 100]!);' },

  // Fresh random values.
  { name: 'every game has the same password', owner: fresh,
    before: 'password: CANDIDATES[randomIndex(CANDIDATES.length)]!', after: 'password: CANDIDATES[0]!' },
  { name: 'only the first 80 passwords are used', owner: fresh,
    before: 'CANDIDATES[randomIndex(CANDIDATES.length)]', after: 'CANDIDATES[randomIndex(80)]' },
  { name: 'some passwords are chosen more often than others', owner: equal,
    before: 'const usable = 256 - (256 % size);', after: 'const usable = 256;' },
  { name: 'the target address is not random', owner: fresh,
    before: 'crypto.getRandomValues(new Uint8Array(5))', after: 'new Uint8Array(5)' },
  { name: 'only one byte of the target address is random', owner: fresh,
    before: 'crypto.getRandomValues(new Uint8Array(5))', after: 'crypto.getRandomValues(new Uint8Array(5)).fill(0, 1)' },
  { name: 'the target address has bytes with one sign', owner: fresh,
    before: '.padStart(2, "0")', after: '' },
  { name: 'the target address does not start with 02', owner: fresh,
    before: '["02", ...tail]', after: '["00", ...tail]' },
  { name: 'every game of the page has the same password', owner: fresh,
    before: 'options.plan ?? randomPlan()', after: 'options.plan ?? { ...randomPlan(), password: CANDIDATES[7]! }' },
  { name: 'every game of the page has the same target', owner: fresh,
    before: 'options.plan ?? randomPlan()', after: 'options.plan ?? { ...randomPlan(), targetAddress: "02:00:00:00:00:00" }' },
  { name: 'the choices of a test are ignored', owner: contract,
    before: 'options.plan ?? randomPlan()', after: 'randomPlan() ?? options.plan' },

  // The iteration count.
  { name: 'the count belongs to another password', owner: outside,
    before: 'makePassword(plan.password)', after: 'makePassword(plan.password.toUpperCase())' },
  { name: 'the count ignores the address that was sent', owner: outside,
    before: 'legacyEarlyExit(plan.targetAddress, address, password)', after: 'legacyEarlyExit(plan.targetAddress, plan.targetAddress, password)' },
  { name: 'the count ignores the target address', owner: outside,
    before: 'legacyEarlyExit(plan.targetAddress, address, password)', after: 'legacyEarlyExit(address, address, password)' },
  { name: 'the two methods are swapped', owner: observed,
    before: 'return model === "legacy-early-exit"', after: 'return model !== "legacy-early-exit"' },
  { name: 'the fixed-work method shows the first point', owner: observed,
    before: 'FIXED_ITERATIONS).iterationsPerformed', after: 'FIXED_ITERATIONS).firstValidAt' },
  { name: 'the fixed-work method stops one iteration too early', owner: observed,
    before: 'password, FIXED_ITERATIONS)', after: 'password, FIXED_ITERATIONS - 1)' },
  { name: 'the oracle shows a wrong count', owner: observed,
    before: 'return count;', after: 'return count + 1;' },
  { name: 'the oracle counts for the target address only', owner: observed,
    before: 'countIterations(model, plan, address);', after: 'countIterations(model, plan, address && plan.targetAddress);' },
  { name: 'a fixed-work reply shows how long the work took', owner: reply,
    before: 'waitUntil(started + FIXED_REPLY_MS)', after: 'waitUntil(started)' },
  { name: 'the waiting time starts after the work', owner: clock,
    before: 'const started = performance.now();\n          const count = countIterations(model, plan, address);',
    after: 'const count = countIterations(model, plan, address);\n          const started = performance.now();' },
  { name: 'only the legacy replies wait', owner: reply,
    before: 'if (model === "fixed-work") waitUntil', after: 'if (model !== "fixed-work") waitUntil' },

  // What the program receives, and the limits.
  { name: 'info() also gives away the password', owner: contract,
    before: '{ candidates: CANDIDATES, target_address: plan.targetAddress }',
    after: '{ candidates: CANDIDATES, target_address: plan.targetAddress, password: plan.password }' },
  { name: 'info() names a wrong target address', owner: contract,
    before: '{ candidates: CANDIDATES, target_address: plan.targetAddress }',
    after: '{ candidates: CANDIDATES, target_address: "02:00:00:00:00:01" }' },
  { name: 'info() leaves out a candidate', owner: contract,
    before: '{ candidates: CANDIDATES, target_address', after: '{ candidates: CANDIDATES.slice(1), target_address' },
  { name: 'info() puts the password first', owner: contract,
    before: '{ candidates: CANDIDATES, target_address',
    after: '{ candidates: [...CANDIDATES].sort((a, b) => Number(b === plan.password) - Number(a === plan.password)), target_address' },
  { name: 'one more observation is allowed', owner: contract,
    before: 'OBSERVATION_LIMIT = 16', after: 'OBSERVATION_LIMIT = 17' },
  { name: 'one more call to info() is allowed', owner: contract,
    before: 'INFO_LIMIT = 8', after: 'INFO_LIMIT = 9' },
  { name: 'the limit of observations is not used', owner: calls,
    before: 'budget: OBSERVATION_LIMIT,', after: 'budget: 1000,' },
  { name: 'the limit of info() is not used', owner: calls,
    before: 'publicLimit: INFO_LIMIT,', after: 'publicLimit: 1000,' },
  { name: 'observations are free', owner: calls,
    before: 'counted: true,', after: 'counted: false,' },
  { name: 'info() uses up an observation', owner: record,
    before: 'counted: false,', after: 'counted: true,' },

  // Wrong arguments.
  { name: 'info() takes any argument', owner: calls,
    before: 'if (!Array.isArray(argument) || argument.length !== 0) {', after: 'if (argument === undefined) {' },
  { name: 'info() takes a list of arguments', owner: calls,
    before: 'if (!Array.isArray(argument) || argument.length !== 0) {', after: 'if (!Array.isArray(argument)) {' },
  { name: 'any text is an address', owner: calls,
    before: '|| !ADDRESS.test(argument)', after: '' },
  { name: 'text after the address is accepted', owner: calls,
    before: '){5}$/;', after: '){5}/;' },
  { name: 'text before the address is accepted', owner: calls,
    before: '= /^[0-9a-f]{2}', after: '= /[0-9a-f]{2}' },
  { name: 'an address may be too short', owner: calls,
    before: '){5}$/;', after: '){4,5}$/;' },
  { name: 'capital letters are accepted', owner: calls,
    before: '){5}$/;', after: '){5}$/i;' },

  // The answer.
  { name: 'the game accepts any answer', owner: answers,
    before: 'parseResult: readAnswer,', after: 'parseResult: (raw: unknown) => raw as readonly string[],' },
  { name: 'one text gets no advice', owner: answers,
    before: 'if (typeof raw === "string") {', after: 'if (raw === undefined) {' },
  { name: 'an answer that is no list counts as an empty list', owner: answers,
    before: 'throw new Error("recover(oracle) must return a list of candidates (list[str]), for example return remaining.");',
    after: 'return [];' },
  { name: 'an unknown text is accepted', owner: answers,
    before: 'if (typeof item !== "string" || !CANDIDATES.includes(item)) {', after: 'if (typeof item !== "string") {' },
  { name: 'the same candidate twice is accepted', owner: answers,
    before: 'if (answer.includes(item)) throw', after: 'if (answer.length > 200) throw' },

  // The words after the game, and the record.
  { name: 'a win with the fixed-work method is not called luck', owner: words,
    before: '    return model === "fixed-work"\n      ? {', after: '    return model === "legacy-early-exit" && password === ""\n      ? {' },
  { name: 'an empty list is explained as a wrong list', owner: fixed,
    before: 'if (answer.length === 0) {', after: 'if (answer.length < 0) {' },
  { name: 'a list without the password is called too long', owner: words,
    before: 'if (!result.containsPassword) {', after: 'if (!result.containsPassword && answer.length === 1) {' },
  { name: 'repeated addresses count as different ones', owner: words,
    before: 'new Set(observations.map((entry) => entry.address)).size', after: 'observations.length' },
  { name: 'the fixed-work note also appears in the first exercise', owner: words,
    before: 'const note = model === "fixed-work"', after: 'const note = model !== "fixed-work" || true' },
  { name: 'the record names a wrong password', owner: record,
    before: '          password: plan.password,', after: '          password: answer[0] ?? "",' },
  { name: 'the record swaps the two conditions', owner: record,
    before: 'only_one_left: result.onlyOne', after: 'only_one_left: result.containsPassword' },
  { name: 'the record lists every call as an observation', owner: record,
    before: '.filter((entry) => entry.method === "observe")', after: '' },
];
