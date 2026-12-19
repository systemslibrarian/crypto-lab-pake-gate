import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('protocol tabs name their panels and support keyboard navigation', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto('./');

  const srp = page.getByRole('tab', { name: 'SRP-6a', exact: true });
  const jpake = page.getByRole('tab', { name: 'J-PAKE', exact: true });
  const srpPanel = page.getByRole('tabpanel', { name: 'SRP-6a', exact: true });
  await expect(srp).toHaveAttribute('aria-controls', 'panel-srp6a');
  await expect(srpPanel).toHaveAttribute('id', 'panel-srp6a');
  await expect(jpake).toBeDisabled();
  await srp.press('Tab');
  await expect(srpPanel).toBeFocused();

  const password = srpPanel.getByRole('textbox', { name: 'Client password' });
  await password.fill('classroom-only');
  await srpPanel.getByRole('button', { name: /Go deeper/ }).press('Enter');
  await expect(srpPanel.getByRole('button', { name: /Back to simple view/ })).toBeFocused();
  await expect(jpake).toBeEnabled();

  const jpakePanel = page.getByRole('tabpanel', { name: 'J-PAKE', exact: true });
  await srp.press('ArrowRight');
  await expect(jpake).toBeFocused();
  await expect(jpake).toHaveAttribute('aria-selected', 'true');
  await expect(jpake).toHaveAttribute('aria-controls', 'panel-jpake');
  await expect(jpakePanel).toHaveAttribute('id', 'panel-jpake');
  await expect(srpPanel).toHaveCount(0);
  await jpake.press('Tab');
  await expect(jpakePanel).toBeFocused();

  const result = await new AxeBuilder({ page }).include('.tabs').include('.tabs__panels')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(result.violations).toEqual([]);

  await jpake.press('ArrowLeft');
  await expect(srp).toHaveAttribute('aria-selected', 'true');
  await expect(password).toHaveValue('classroom-only');
});
