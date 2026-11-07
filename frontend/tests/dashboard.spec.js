import { test, expect } from '@playwright/test';
import path from 'node:path';
import fs from 'node:fs/promises';

async function loadSample(page) {
  await page.goto('/');
  await expect(page.getByRole('button', { name: 'Load sample' })).toBeEnabled();
  await page.getByRole('button', { name: 'Load sample' }).click();
  await expect(page.getByText('Analysis complete · 100 packets processed.')).toBeVisible();
  await expect(page.getByText('1–8 of 100 packets')).toBeVisible();
}

test('sample analysis, chart, pagination, filters, insights, and rule toggles', async ({ page }, testInfo) => {
  const errors = [];
  page.on('pageerror', error => errors.push(error.message));
  await loadSample(page);
  const metrics = await (await page.request.get('/api/metrics')).json();
  const formatPercent = n => `${(n * 100).toFixed(2)}%`;
  await expect(page.locator('.performance-value')).toContainText(formatPercent(metrics.model.benchmark.accuracy));
  await expect(page.locator('.performance-value')).toContainText(formatPercent(metrics.model.benchmark.f1));
  expect(metrics.model.model_name).toBe('v7-short-window-history');
  await page.getByText('Additional detection checks', { exact: true }).click();
  await expect(page.getByText(/Previously inspected captures/)).toBeVisible();
  await expect(page.locator('.traffic-chart svg').first()).toBeVisible();
  await page.getByRole('button', { name: 'Next page' }).click();
  await expect(page.getByText('9–16 of 100 packets')).toBeVisible();
  await page.getByRole('textbox', { name: 'Search MAC address' }).fill('does-not-exist');
  await expect(page.getByText('No packets match these filters.')).toBeVisible();
  await page.getByRole('button', { name: 'Clear', exact: true }).click();
  await expect(page.getByText('1–8 of 100 packets')).toBeVisible();
  await page.getByRole('combobox', { name: 'Filter severity' }).selectOption('high');
  await expect(page.locator('.table-scroll')).toHaveAttribute('aria-busy', 'false');
  await page.getByRole('button', { name: 'Clear', exact: true }).click();
  await page.getByRole('button', { name: /View all .* features/ }).click();
  await expect(page.getByRole('button', { name: 'Show top 5' })).toBeVisible();
  await page.getByRole('button', { name: 'Show top 5' }).click();
  await page.getByRole('switch', { name: 'iptables rules' }).click();
  await expect(page.getByRole('switch', { name: 'iptables rules' })).toBeChecked();
  await page.getByText('iptables-review.txt', { exact: true }).click();
  await expect(page.locator('pre')).toContainText('nothing has been executed');
  await page.getByRole('switch', { name: 'iptables rules' }).click();
  await page.screenshot({ path: testInfo.outputPath('dashboard-desktop.png'), fullPage: true });
  expect(errors).toEqual([]);
});

test('real multipart upload and JSON/CSV downloads match filters', async ({ page }) => {
  await page.goto('/');
  await expect(page.getByRole('button', { name: 'Upload capture', exact: true })).toBeEnabled();
  await page.getByLabel('Upload capture file').setInputFiles(path.resolve('../data/sample_awid.csv'));
  await expect(page.getByText('Analysis complete · 100 packets processed.')).toBeVisible();
  await expect(page.getByText('1–8 of 100 packets')).toBeVisible();
  const jsonDownload = page.waitForEvent('download');
  await page.getByRole('button', { name: 'JSON', exact: true }).click();
  const jsonFile = await jsonDownload;
  expect(jsonFile.suggestedFilename()).toBe('wids-packets.json');
  const payload = JSON.parse(await fs.readFile(await jsonFile.path(), 'utf8'));
  expect(payload.packets).toHaveLength(100);
  await page.getByRole('textbox', { name: 'Search MAC address' }).fill('no-match');
  await expect(page.getByText('No packets match these filters.')).toBeVisible();
  const csvDownload = page.waitForEvent('download');
  await page.getByRole('button', { name: 'CSV', exact: true }).click();
  const csvFile = await csvDownload;
  expect((await fs.readFile(await csvFile.path(), 'utf8')).trim().split('\n')).toHaveLength(1);
});

test('malformed upload explains failure and preserves the previous capture', async ({ page }) => {
  await loadSample(page);
  await page.getByLabel('Upload capture file').setInputFiles({ name: 'invalid.csv', mimeType: 'text/csv', buffer: Buffer.from('invalid,csv\n') });
  await expect(page.getByRole('alert')).toContainText('155');
  await expect(page.getByText('1–8 of 100 packets')).toBeVisible();
  await expect(page.getByRole('button', { name: 'Upload capture', exact: true })).toBeEnabled();
});

test('mobile layout has no page overflow and remains operable', async ({ page }, testInfo) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await loadSample(page);
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
  await page.getByRole('combobox', { name: 'Filter attack type' }).selectOption('suspected_evil_twin');
  await expect(page.locator('.table-scroll')).toHaveAttribute('aria-busy', 'false');
  await page.getByRole('button', { name: 'Clear', exact: true }).click();
  await page.screenshot({ path: testInfo.outputPath('dashboard-mobile.png'), fullPage: true });
});

test('API disconnect is visible and retry recovers', async ({ page }) => {
  await page.route('**/api/**', route => route.abort());
  await page.goto('/');
  await expect(page.getByRole('alert')).toContainText('Cannot reach the API');
  await page.unroute('**/api/**');
  await page.getByRole('button', { name: 'Retry' }).click();
  await expect(page.getByRole('button', { name: 'Load sample' })).toBeEnabled();
});
