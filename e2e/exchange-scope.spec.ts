import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('J-PAKE teaches and displays two public elements per peer before password mixing', async ({ page }) => {
  await page.goto('./');
  await page.getByRole('button', { name: /Go deeper/ }).press('Enter');
  await page.getByRole('tab', { name: 'J-PAKE', exact: true }).press('Enter');
  const panel = page.getByRole('tabpanel');
  const explainer = panel.getByRole('region', { name: 'About J-PAKE' });
  await expect(explainer).toContainText('each send two public group elements');
  await expect(explainer).toContainText('Round 2 uses the password');
  const step = panel.getByRole('button', { name: 'Step ▸' });
  await panel.getByRole('textbox', { name: 'Peer A password' }).fill('classroom proof');
  await panel.getByRole('textbox', { name: 'Peer B password' }).fill('classroom proof');
  for (let i = 0; i < 2; i++) await step.press('Enter');
  const cards = panel.locator('.wcard');
  await expect(cards).toHaveCount(2);
  await expect(cards.first().locator('.wfield__name')).toHaveText(['g1', 'g2', 'V1', 'r1', 'V2', 'r2', 'id']);
  await expect(cards.last().locator('.wfield__name')).toHaveText(['g3', 'g4', 'V3', 'r3', 'V4', 'r4', 'id']);
  await expect(cards.first()).toContainText('two public group elements');
  await expect(cards.last()).toContainText('two public elements');
  await expect(panel.locator('.verdict--pending')).toBeVisible();
  for (let i = 0; i < 3; i++) await step.press('Enter');
  await expect(cards).toHaveCount(3);
  await expect(cards.last()).toContainText('uses its own password');
  await expect(panel.locator('.verdict--pending')).toBeVisible();
  for (let i = 0; i < 9; i++) await step.press('Enter');
  await expect(panel.locator('.verdict--ok')).toBeVisible();
  const audit = await new AxeBuilder({ page }).include('.explainer')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21aa']).analyze();
  expect(audit.violations).toEqual([]);
});

test('CPace identifies both share messages as the key transcript before confirmation', async ({ page }) => {
  await page.goto('./');
  await page.getByRole('button', { name: /Go deeper/ }).press('Enter');
  await page.getByRole('tab', { name: 'CPace', exact: true }).press('Enter');
  const panel = page.getByRole('tabpanel');
  const explainer = panel.getByRole('region', { name: 'About CPace' });
  await expect(explainer).toContainText('both public shares and their associated data');
  await expect(explainer).toContainText('separate confirmation tags');
  const step = panel.getByRole('button', { name: 'Step ▸' });
  for (let i = 0; i < 4; i++) await step.press('Enter');
  await expect(panel.locator('.wcard')).toHaveCount(2);
  const fingerprints = await panel.locator('.keycard__fp-value').allTextContents();
  expect(fingerprints).toHaveLength(2);
  expect(fingerprints[0]).toBe(fingerprints[1]);
  await expect(panel.locator('.verdict--pending')).toBeVisible();
  for (let i = 0; i < 4; i++) await step.press('Enter');
  await expect(panel.locator('.wcard')).toHaveCount(4);
  await expect(panel.locator('.verdict--ok')).toBeVisible();
});

test('password fields expose the classroom warning and protocol-specific instructions', async ({ page }) => {
  await page.goto('./');
  const panel = page.getByRole('tabpanel');
  const client = panel.getByRole('textbox', { name: 'Client password' });
  await expect(client).toHaveAccessibleDescription(/never a real password.*normalizes passwords to Unicode NFC/);
  await page.getByRole('button', { name: /Go deeper/ }).press('Enter');
  for (const name of ['J-PAKE', 'CPace', 'Dragonfly']) {
    await page.getByRole('tab', { name, exact: true }).press('Enter');
    for (const peer of ['Peer A password', 'Peer B password']) {
      await expect(panel.getByRole('textbox', { name: peer }))
        .toHaveAccessibleDescription(/never a real password.*A blank Peer A uses hunter2.*a blank Peer B follows Peer A/);
    }
  }
  const audit = await new AxeBuilder({ page }).include('.controls')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21aa']).analyze();
  expect(audit.violations).toEqual([]);
});

test('interrupted SRP registration preserves the earlier credential and offers retry', async ({ page }) => {
  await page.setViewportSize({ width: 380, height: 844 });
  await page.goto('./');
  const panel = page.getByRole('tabpanel');
  const password = panel.getByRole('textbox', { name: 'Client password' });
  const register = panel.getByRole('button', { name: 'Register SRP credential', exact: true });
  const honest = panel.getByRole('button', { name: 'Honest run', exact: true });
  const status = panel.locator('#srp6a-registration-status');
  await password.fill('second classroom e\u0301');
  await page.evaluate(() => {
    const original = crypto.getRandomValues;
    crypto.getRandomValues = function () {
      crypto.getRandomValues = original;
      throw new Error('Simulated registration interruption');
    };
  });

  await register.press('Enter');
  await expect(status).toContainText('The previous registration is still active');
  await expect(status.locator('..')).toHaveAttribute('role', 'status');
  await expect(register).toBeFocused();
  await expect(password).toHaveValue('second classroom e\u0301');
  const scan = await new AxeBuilder({ page }).include('#srp6a-registration-status')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);

  await password.fill('hunter2');
  await honest.press('Enter');
  await expect(panel.locator('.verdict')).toHaveClass(/verdict--ok/);

  await password.fill('second classroom e\u0301');
  await register.press('Enter');
  await expect(status).toContainText('SRP credential registered. The handshake is ready. No key is confirmed yet.');
  await expect(status.locator('..')).toHaveAttribute('role', 'status');
  await expect(panel.locator('.verdict--ok')).toHaveCount(0);
  await expect(panel.locator('.wcard')).toHaveCount(0);
  await expect(register).toBeFocused();
  await password.fill('second classroom é');
  await honest.press('Enter');
  await expect(panel.locator('.verdict')).toHaveClass(/verdict--ok/);
  await expect(status).toHaveCount(0);
  await expect(password).toHaveValue('second classroom é');
});

test('a post-registration setup interruption removes the previous SRP result', async ({ page }) => {
  const errors: string[] = [];
  page.on('pageerror', error => errors.push(error.message));
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('./');
  const panel = page.getByRole('tabpanel');
  const register = panel.getByRole('button', { name: 'Register SRP credential' });
  const honest = panel.getByRole('button', { name: 'Honest run' });
  const confirmed = panel.locator('.verdict--ok');

  await honest.press('Enter');
  await expect(confirmed).toBeVisible();
  await expect(panel.locator('.wcard')).not.toHaveCount(0);
  const interruptPreparation = () => page.evaluate(() => {
    const original = crypto.getRandomValues;
    crypto.getRandomValues = function (bytes) {
      if (bytes?.byteLength === 48) {
        crypto.getRandomValues = original;
        throw new Error('Simulated interruption after the registration salt');
      }
      return Reflect.apply(original, crypto, [bytes]);
    };
  });

  await interruptPreparation();
  await register.press('Enter');
  await expect(panel.locator('#srp6a-registration-status')).toContainText('The new SRP credential was registered');
  await expect(panel.locator('#srp6a-registration-status')).toContainText('No key is confirmed');
  await expect(confirmed).toHaveCount(0);
  await expect(panel.locator('.wcard')).toHaveCount(0);
  await expect(register).toBeFocused();
  expect(errors).toEqual([]);

  await honest.press('Enter');
  await expect(confirmed).toBeVisible();
  await expect(panel.locator('#srp6a-registration-status')).toHaveCount(0);

  const password = panel.getByRole('textbox', { name: 'Client password' });
  await password.fill('a different classroom credential');
  await interruptPreparation();
  await register.press('Enter');
  await expect(panel.locator('#srp6a-registration-status')).toContainText('The new SRP credential was registered');
  await honest.press('Enter');
  await expect(confirmed).toBeVisible();
  await expect(password).toHaveValue('a different classroom credential');
  expect(errors).toEqual([]);
});

test('an interrupted ordinary handshake retires the previous SRP result', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  const errors: string[] = [];
  page.on('pageerror', error => errors.push(error.message));
  await page.goto('./');
  const panel = page.getByRole('tabpanel');
  const honest = panel.getByRole('button', { name: 'Honest run', exact: true });
  const status = panel.locator('.status');
  const confirmed = panel.locator('.verdict--ok');
  const stopNextSample = () => page.evaluate(() => {
    const original = crypto.getRandomValues;
    crypto.getRandomValues = function () {
      crypto.getRandomValues = original;
      throw new Error('Temporary classroom sampling interruption');
    };
  });

  await honest.press('Enter');
  await expect(confirmed).toBeVisible();
  await stopNextSample();
  await honest.press('Enter');
  await expect(status).toContainText('Handshake could not finish. No key was confirmed for this attempt.');
  await expect(confirmed).toHaveCount(0);
  await expect(panel.locator('.wcard')).toHaveCount(0);
  await expect(honest).toBeFocused();
  const scan = await new AxeBuilder({ page }).include('.status')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);

  await honest.press('Enter');
  await expect(status).not.toContainText('Handshake could not finish');
  await expect(confirmed).toBeVisible();

  const wrong = panel.getByRole('button', { name: 'Wrong password', exact: true });
  const step = panel.getByRole('button', { name: 'Step ▸' });
  await page.evaluate(() => {
    const original = crypto.getRandomValues;
    document.addEventListener('restore-random', () => { crypto.getRandomValues = original; }, { once: true });
    crypto.getRandomValues = () => { throw new Error('Persistent classroom sampling interruption'); };
  });
  await wrong.press('Enter');
  await expect(status).toContainText('Handshake could not finish');
  await expect(confirmed).toHaveCount(0);
  await step.press('Enter');
  await expect(step).toBeFocused();
  await expect(confirmed).toHaveCount(0);
  await page.evaluate(() => document.dispatchEvent(new Event('restore-random')));
  await wrong.press('Enter');
  await expect(status).not.toContainText('Handshake could not finish');
  await expect(confirmed).toHaveCount(0);
  await honest.press('Enter');
  await expect(confirmed).toBeVisible();
  expect(errors).toEqual([]);
});

test('the SRP share animation ends while the keyboard glossary stays focused', async ({ page }) => {
  await page.clock.install();
  await page.goto('./');
  const panel = page.getByRole('tabpanel');
  await panel.getByRole('button', { name: 'Step ▸' }).press('Enter');
  const client = panel.locator('.split__peer').first();
  const glossary = client.getByRole('note', { name: /my private nonce/i });
  await glossary.focus();
  await expect(glossary).toBeFocused();
  await expect(client.locator('.scratch--stayed')).toHaveCount(1);

  await page.clock.runFor(1400);
  await expect(client.locator('.scratch--stayed')).toHaveCount(0);
  await expect(glossary).toBeFocused();
  await expect(glossary.getByRole('tooltip')).toBeVisible();
  const scan = await new AxeBuilder({ page }).include('.split__peer')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});
