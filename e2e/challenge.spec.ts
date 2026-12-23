import { readFileSync } from 'node:fs';
import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page } from '@playwright/test';

const program = (path: string): string =>
  readFileSync(new URL(`../python/${path}`, import.meta.url), 'utf8');

/* ---------- This lab ---------- */

const LAB = {
  kind: 'Recover',
  level: 'Advanced',
  kit: 'pake-gate-python-kit.zip',
  reading: '#further-reading',
  readingItems: 4,
  define: 'def recover(oracle) -> list[str]:',
  /** Programs that break a rule of the game, and words the error must contain. The unit tests cover the other rules. */
  misuse: [
    { body: 'return oracle.info("candidates")', says: /nothing between the parentheses/ },
    { body: 'return [oracle.observe(b"abcdef")]', says: /needs one device address as text/ },
    { body: 'return [oracle.observe(f"02:00:00:00:00:{n:02x}") for n in range(17)]', says: /allows 16 oracle calls/ },
    { body: 'return oracle.info()["candidates"][0]', says: /it returned one text\. Put the text into a list/ },
    { body: 'return ["letmein"]', says: /must be a candidate/ },
    { body: 'return oracle.info()["candidates"][:1] * 2', says: /the same candidate twice/ },
  ],
};

/** The control calculates the counts for the address of the target device, not for the address that it sent. */
const EXERCISES = [
  {
    id: 'dragonblood-legacy-early-exit',
    starter: program('starters/legacy_early_exit.py'),
    solution: program('solutions/legacy_early_exit.py'),
    control: program('solutions/legacy_early_exit.py')
      .replace('if legacy_count(password, target, address) == observed', 'if legacy_count(password, target, target) == observed'),
    controlSays: 'No candidate is left',
  },
];

/** The exercise in which the worked program is meant to lose: only the chance of one guess is left. */
const FIXED_WORK = {
  id: 'dragonblood-fixed-work',
  starter: program('starters/fixed_work.py'),
  solution: program('solutions/fixed_work.py'),
};

test.describe('Python Challenge in this lab', () => {
  test.describe.configure({ timeout: 300_000 });

  test('with the fixed-work method the counts rule out nothing, and only the chance of one guess is left', async ({ page }) => {
    await page.goto('./#challenge');
    await page.locator('#student-exercise').selectOption(FIXED_WORK.id);
    await expect(page.locator('#student-code')).toHaveValue(FIXED_WORK.starter);
    expect(FIXED_WORK.starter).toContain(LAB.define);
    expect(await wins(page, FIXED_WORK.starter)).toBe(0);

    // One game is won with probability 1/100. Theory for 100 games: 1 win, and 9 or more in fewer than 1 of a million runs.
    expect(await wins(page, FIXED_WORK.solution, 100)).toBeLessThan(9);
    await expect(page.locator('#student-trial')).toContainText(/The password is not in your list|The guess was right/);
    await expect(page.locator('#student-trial')).toContainText('Observations: 3. Different addresses: 3.');

    // The program of the first exercise expects small counts, so it rules out every candidate.
    expect(await wins(page, EXERCISES[0]!.solution)).toBe(0);
    await expect(page.locator('#student-trial')).toContainText('No candidate is left');

    await page.locator('#student-worked summary').click();
    await expect(page.locator('#student-worked-code')).toHaveText(FIXED_WORK.solution);
  });

  test('a program that sends the same address every time learns only one count', async ({ page }) => {
    await page.goto('./#challenge');
    // It wins 1 game in 69. Theory for 20 games: 0.3 wins, and 6 or more in fewer than 1 of a million runs.
    const sameAddress = EXERCISES[0]!.solution.replace('{number:02x}', '01');
    expect(sameAddress).not.toBe(EXERCISES[0]!.solution);
    expect(await wins(page, sameAddress, 20)).toBeLessThan(6);
    await expect(page.locator('#student-trial')).toContainText('Observations: 16. Different addresses: 1.');
  });

  test('the quick reference says that recover returns a list of text', async ({ page }) => {
    await page.goto('./#challenge');
    const reference = page.locator('#student-python-reference');
    await reference.locator('summary').click();
    await expect(reference.locator('li').first()).toContainText('recover(oracle) returns a list of candidates as text (list[str])');
    await expect(reference).not.toContainText('returns bytes');
    await expect(reference).not.toContainText('byte format on the card');
  });

  test('Challenge is the last tab, is never locked, keeps the program and follows the address', async ({ page }) => {
    await page.goto('.');
    const tab = page.getByRole('tab', { name: 'Challenge', exact: true });
    const srp = page.getByRole('tab', { name: 'SRP-6a', exact: true });
    // The strip shows the number 05 in front of the title; the number is hidden from screen readers.
    await expect(page.getByRole('tab').last()).toHaveText('05 Challenge');
    await expect(page.getByRole('tab').last()).toHaveAccessibleName('Challenge');
    await expect(tab).toBeEnabled();
    await expect(tab).toHaveAttribute('id', 'tab-challenge');
    await expect(tab).toHaveAttribute('aria-controls', 'panel-challenge');
    await expect(page.locator('#panel-challenge')).toHaveAttribute('aria-labelledby', 'tab-challenge');
    await expect(page.locator('#panel-challenge')).toBeHidden();
    await expect(page.locator('#challenge')).toBeEmpty();

    // Opened by hand, the tab puts #challenge into the address, and the program stays.
    await tab.click();
    await expect(page).toHaveURL(/#challenge$/);
    await expect(page.locator('.tabs__gate')).toBeHidden();
    await page.locator('#student-code').fill('# my own work\n');
    await srp.click();
    await expect(page).not.toHaveURL(/#/);
    await expect(page.locator('#panel-challenge')).toBeHidden();
    await expect(page.locator('.tabs__gate')).toBeVisible();
    await page.locator('.challenge-callout a').click();
    await expect(page).toHaveURL(/#challenge$/);
    await expect(page.locator('#student-code')).toHaveValue('# my own work\n');

    // The keyboard reaches it in both directions and passes the locked tabs.
    await tab.focus();
    await page.keyboard.press('ArrowRight');
    await expect(srp).toBeFocused();
    await expect(page).not.toHaveURL(/#/);
    await page.keyboard.press('ArrowLeft');
    await expect(tab).toBeFocused();
    await expect(page).toHaveURL(/#challenge$/);
    await page.keyboard.press('Home');
    await expect(srp).toBeFocused();
    await expect(srp).toHaveAttribute('aria-selected', 'true');
    await page.keyboard.press('End');
    await expect(tab).toBeFocused();
    await expect(tab).toHaveAttribute('aria-selected', 'true');
    await expect(page.locator('#student-code')).toHaveValue('# my own work\n');
  });

  test('a visit that starts at the Challenge still unlocks the other protocols in the normal way', async ({ page }) => {
    await page.goto('./#challenge');
    await expect(page.locator('#tab-dragonfly')).toBeDisabled();
    await page.getByRole('tab', { name: 'SRP-6a', exact: true }).click();
    await page.locator('#panel-srp6a').getByRole('button', { name: /Go deeper/ }).click();
    await page.locator('#tab-dragonfly').click();
    await page.getByRole('button', { name: 'Dragonblood side-channel' }).click();
    await expect(page.locator('.dblood')).toBeVisible();
  });

  test('a direct link and a share link land on the panel, below the page header', async ({ page, context }) => {
    const expectLanding = async (opened: Page): Promise<void> => {
      const space = () => opened.evaluate(() =>
        document.querySelector('#challenge')!.getBoundingClientRect().top
          - document.querySelector('.cl-topbar')!.getBoundingClientRect().bottom);
      await expect.poll(space).toBeLessThan(60);
      expect(await space()).toBeGreaterThanOrEqual(0);
    };
    await page.goto('./#challenge');
    await expectLanding(page);
    await page.locator('#student-share').click();
    const shared = await context.newPage();
    await shared.goto(await page.locator('#student-share-link').inputValue());
    await expect(shared).toHaveURL(/#share=/);
    await expect(shared.locator('#tab-challenge')).toHaveAttribute('aria-selected', 'true');
    await expectLanding(shared);
  });
});

/* ---------- The same in every lab ---------- */

const FIRST = EXERCISES[0]!;
const RUNTIME = { timeout: 120_000 };

/** Start a run and wait for that run, not an earlier one, to finish. */
async function run(page: Page, source: string, trials = 10): Promise<string> {
  const state = page.locator('#student-state');
  const previous = await state.getAttribute('data-run-id');
  await page.locator('#student-code').fill(source);
  await page.locator('#student-trials').fill(String(trials));
  await page.locator('#student-run').click();
  await expect(state).not.toHaveAttribute('data-run-id', previous ?? '', RUNTIME);
  await expect(state).toHaveAttribute('data-state', /^(complete|error)$/, RUNTIME);
  return (await state.getAttribute('data-state'))!;
}

async function wins(page: Page, source: string, trials = 10): Promise<number> {
  const state = await run(page, source, trials);
  expect(state, await page.locator('#student-state').innerText()).toBe('complete');
  await expect(page.locator('#student-completed')).toHaveText(String(trials));
  return Number(await page.locator('#student-wins').textContent());
}

async function expectError(page: Page, source: string, says: string | RegExp): Promise<void> {
  expect(await run(page, source)).toBe('error');
  await expect(page.locator('#student-state')).toContainText(says);
  await expect(page.locator('#student-wins')).toHaveText('0');
}

test.describe('Python Challenge', () => {
  test.describe.configure({ timeout: 180_000 });

  test('the panel has the shared layout and loads no Python before the first run', async ({ page }) => {
    const runtimeRequests: string[] = [];
    page.on('request', (request) => {
      if (request.url().includes('/pyodide/')) runtimeRequests.push(request.url());
    });
    await page.goto('.');
    await expect(page.locator('.cl-hero + .challenge-callout a')).toHaveText(
      '🎯 Challenge — write your own attack in Python and measure it →',
    );
    await page.locator('.challenge-callout a').click();
    await expect(page).toHaveURL(/#challenge$/);
    await expect(page.locator('#challenge h2').first()).toHaveText('Challenge');
    await expect(page.locator('#challenge h2').first()).toBeInViewport();
    await expect(page.locator('.challenge-kind')).toHaveText(LAB.kind);
    await expect(page.locator('.challenge-level')).toHaveText(LAB.level);
    // The panel stands after every exhibit and before the page's footer and its reading list.
    expect(await page.evaluate((reading) => {
      const panel = document.querySelector('#challenge')!;
      const before = (selector: string) =>
        Boolean(panel.compareDocumentPosition(document.querySelector(selector)!) & Node.DOCUMENT_POSITION_FOLLOWING);
      return { count: document.querySelectorAll('#challenge').length, footer: before('footer'), reading: before(reading) };
    }, LAB.reading)).toEqual({ count: 1, footer: true, reading: true });
    // The reading list keeps every entry that it had. Later additions are welcome.
    expect(await page.locator(`${LAB.reading} li`).count()).toBeGreaterThanOrEqual(LAB.readingItems);
    await expect(page.locator('#challenge')).toHaveAttribute('data-runner-release', '2026.12.10.1');
    await expect(page.locator('#challenge')).toHaveAttribute('data-pyodide-version', '314.0.8');
    expect(
      await page.locator('[data-challenge-part]').evaluateAll((nodes) =>
        nodes.map((node) => (node as HTMLElement).dataset.challengePart),
      ),
    ).toEqual(['title', 'goal', 'intro', 'reference', 'editor', 'execution', 'results', 'solution', 'share', 'kit']);

    for (const exercise of EXERCISES) {
      if (EXERCISES.length > 1) await page.locator('#student-exercise').selectOption(exercise.id);
      await expect(page.locator('#student-code')).toHaveValue(exercise.starter);
      expect(exercise.starter).toContain(LAB.define);
    }
    const kit = page.locator('#student-python-kit a');
    await expect(kit).toHaveAttribute('href', LAB.kit);
    const file = await page.request.get(new URL(LAB.kit, page.url()).href);
    expect(file.status()).toBe(200);
    expect((await file.body()).subarray(0, 2).toString()).toBe('PK');
    expect(runtimeRequests).toEqual([]);
  });

  test('earlier Challenge links open the same panel', async ({ page }) => {
    for (const anchor of ['student-adversary', 'attack-challenge']) {
      await page.goto(`./#${anchor}`);
      await expect(page).toHaveURL(/#challenge$/);
      await expect(page.locator('#challenge h2').first()).toBeInViewport();
    }
    await page.evaluate(() => { location.hash = '#attack-challenge'; });
    await expect(page).toHaveURL(/#challenge$/);
  });

  for (const exercise of EXERCISES) {
    test(`${exercise.id}: the solution wins every game, the starter and the control win none`, async ({ page }) => {
      await page.goto('./#challenge');
      if (EXERCISES.length > 1) await page.locator('#student-exercise').selectOption(exercise.id);
      expect(await wins(page, exercise.starter)).toBe(0);
      expect(await wins(page, exercise.control)).toBe(0);
      await expect(page.locator('#student-trial')).toContainText(exercise.controlSays);
      expect(await wins(page, exercise.solution)).toBe(10);
      await expect(page.locator('#student-success')).toHaveText(/100/);

      // The solution on the page is the program that was just measured.
      await page.locator('#student-worked summary').click();
      await expect(page.locator('#student-worked-code')).toHaveText(exercise.solution);
      await page.locator('#student-load-worked').click();
      await expect(page.locator('#student-code')).toHaveValue(exercise.solution);
    });
  }

  test('a result stays until the program really changes, and every run is new', async ({ page }) => {
    await page.goto('./#challenge');
    const state = page.locator('#student-state');
    expect(await wins(page, FIRST.solution)).toBe(10);
    const first = (await state.getAttribute('data-run-id'))!;
    await page.locator('#student-code').dispatchEvent('input');
    await page.locator('#student-trials').dispatchEvent('input');
    await expect(state).toHaveAttribute('data-state', 'complete');
    await expect(state).toHaveAttribute('data-run-id', first);

    await page.locator('#student-code').fill(`${FIRST.solution}\n# a real change\n`);
    await expect(state).toHaveAttribute('data-state', 'retired');
    await expect(state).toContainText('Run again');

    await page.locator('#student-run').click();
    await expect(state).not.toHaveAttribute('data-run-id', first);
    const second = (await state.getAttribute('data-run-id'))!;
    await page.locator('#student-run').dispatchEvent('click');
    await expect(state).toHaveAttribute('data-state', 'complete', RUNTIME);
    await expect(state).toHaveAttribute('data-run-id', second);
  });

  test('breaking a rule of the game is an error, never a win, and the next run is clean', async ({ page }) => {
    await page.goto('./#challenge');
    for (const { body, says } of LAB.misuse) {
      await expectError(page, `${LAB.define}\n    ${body}\n`, says);
    }
    expect(await wins(page, FIRST.solution)).toBe(10);
  });

  test('exceptions, missing answers and endless loops are named, and the next run is clean', async ({ page }) => {
    await page.goto('./#challenge');
    await expectError(page, `${LAB.define}\n    raise RuntimeError("student marker")\n`, 'student marker');
    await expectError(page, `${LAB.define}\n    pass\n`, 'finished without returning anything');
    await expectError(page, `${LAB.define}\n    while True:\n        pass\n`, 'exceeded its 4000 ms time limit');
    expect(await wins(page, FIRST.solution)).toBe(10);
  });

  test('when Python cannot load, the page says so and still offers the kit', async ({ page }) => {
    await page.route('**/pyodide/**', (route) => route.abort());
    await page.goto('./#challenge');
    await expectError(page, FIRST.solution, 'Python could not be loaded');
    await expect(page.locator('#student-python-kit a')).toBeVisible();
  });

  test('shared links carry the program without running it, and bad links are refused', async ({ page, context }) => {
    await page.goto('./#challenge');
    await page.locator('#student-code').fill(FIRST.control);
    await page.locator('#student-share').click();
    const link = await page.locator('#student-share-link').evaluate((node) =>
      (node as HTMLInputElement).value || (node as HTMLAnchorElement).href || node.textContent || '',
    );
    expect(link).toContain('#share=');

    await page.locator('#student-code').fill(`# ${'x'.repeat(9000)}\n${FIRST.control}`);
    await page.locator('#student-share').click();
    await expect(page.locator('#student-share-status')).toContainText('too long to share as a link');
    await expect(page.locator('#student-share-link')).toBeHidden();

    for (const [url, opened] of [[link, true], [`${page.url().split('#')[0]}#share=not-really-base64!!`, false]] as const) {
      const other = await context.newPage();
      const requested: string[] = [];
      other.on('request', (request) => requested.push(request.url()));
      await other.goto(url);
      if (opened) await expect(other.locator('#student-code')).toHaveValue(FIRST.control);
      else await expect(other.locator('#student-share-status')).toContainText('damaged');
      await expect(other.locator('#student-completed')).toHaveText('0');
      expect(requested.some((request) => request.includes('/pyodide/'))).toBe(false);
      await other.close();
    }
  });

  for (const [name, width] of [['desktop', 1280], ['phone', 380], ['small phone', 320]] as const) {
    test(`the finished panel passes axe and fits a ${name} screen`, async ({ page }) => {
      await page.setViewportSize({ width, height: 900 });
      await page.goto('./#challenge');
      expect(await wins(page, FIRST.solution)).toBe(10);
      await page.locator('#student-worked summary').click();
      const results = await new AxeBuilder({ page }).include('#challenge').include(LAB.reading).analyze();
      expect(results.violations).toEqual([]);
      const tooWide = await page.locator(`#challenge, ${LAB.reading}`).evaluateAll((nodes) =>
        nodes.filter((node) => node.scrollWidth > node.clientWidth + 1).map((node) => node.id),
      );
      expect(tooWide).toEqual([]);
      expect(await page.evaluate(() => document.documentElement.scrollWidth - innerWidth)).toBeLessThanOrEqual(0);
    });
  }
});
