import { expect, test } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';

test('public wire copy announces denial and exact retry without moving focus', async ({ page }) => {
  const writes: string[] = [];
  await page.exposeFunction('recordWireCopy', (value: string) => {
    writes.push(value);
  });
  await page.addInitScript(() => {
    let first = true;
    const record = (window as unknown as { recordWireCopy: (value: string) => Promise<void> }).recordWireCopy;
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: {
        writeText: async (value: string) => {
          if (first) {
            first = false;
            throw new DOMException('Clipboard denied for this test', 'NotAllowedError');
          }
          await record(value);
        },
      },
    });
    document.execCommand = () => { throw new Error('Legacy copy unavailable for this test'); };
  });
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto('./');
  const panel = page.getByRole('tabpanel');
  await panel.getByRole('button', { name: 'Step ▸' }).press('Enter');
  const wire = panel.getByRole('region', { name: 'the wire (transcript)' });
  const share = wire.locator('.hexbox').filter({ has: page.getByRole('button', { name: 'Copy A', exact: true }) });
  const copy = share.getByRole('button', { name: 'Copy A', exact: true });
  const status = share.getByRole('status');
  const value = await share.locator('.hexbox__value').innerText();

  await copy.press('Enter');
  await expect(status).toHaveText('Clipboard copy failed. Try again.');
  await expect(copy).toBeFocused();
  await expect(share.locator('.hexbox__value')).toHaveText(value);
  await expect(page.locator('body > textarea')).toHaveCount(0);

  await copy.press('Enter');
  await expect(status).toHaveText('Copied to clipboard.');
  await expect(copy).toBeFocused();
  expect(writes).toEqual([value]);
  const result = await new AxeBuilder({ page }).include('.split__wire')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(result.violations).toEqual([]);
});

test('public wire copies wait for the earlier clipboard request', async ({ page }) => {
  const writes: string[] = [];
  let finishFirst!: () => void;
  const firstWrite = new Promise<void>(resolve => { finishFirst = resolve; });
  await page.exposeFunction('writeWireValue', async (value: string) => {
    writes.push(value);
    if (writes.length === 1) await firstWrite;
  });
  await page.addInitScript(() => {
    const write = (window as unknown as { writeWireValue: (value: string) => Promise<void> }).writeWireValue;
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: { writeText: write },
    });
  });
  await page.goto('./');
  const panel = page.getByRole('tabpanel');
  const step = panel.getByRole('button', { name: 'Step ▸' });
  await step.press('Enter');
  await step.press('Enter');
  const wire = panel.getByRole('region', { name: 'the wire (transcript)' });
  const share = wire.getByRole('button', { name: 'Copy A', exact: true });
  const salt = wire.getByRole('button', { name: 'Copy salt', exact: true });
  await share.press('Enter');
  await expect(share.locator('..').getByRole('status')).toHaveText('Copying to clipboard.');
  await salt.press('Enter');
  await expect(salt.locator('..').getByRole('status')).toHaveText('A copy is already in progress. Try again when it finishes.');
  await expect(salt).toBeFocused();
  expect(writes).toHaveLength(1);

  finishFirst();
  await expect(share.locator('..').getByRole('status')).toHaveText('Copied to clipboard.');
  await salt.press('Enter');
  await expect(salt.locator('..').getByRole('status')).toHaveText('Copied to clipboard.');
  expect(writes).toEqual([
    await share.locator('..').locator('code').innerText(),
    await salt.locator('..').locator('code').innerText(),
  ]);
});
