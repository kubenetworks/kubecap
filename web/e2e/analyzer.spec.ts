import { expect, test, type Page } from '@playwright/test';
import { readFile } from 'node:fs/promises';

const sessionID = '11111111-1111-1111-1111-111111111111';

async function login(page: Page, token = 'valid-token') {
  await page.goto('/');
  await expect(page.getByRole('heading', { name: 'KubeCap Packet Analyzer' })).toBeVisible();
  await page.getByLabel(/kubernetes token/i).fill(token);
  await page.getByRole('button', { name: /sign in/i }).click();
  await expect(page.getByText(/signed in as/i)).toBeVisible();
  await page.getByLabel(/^namespace$/i).fill('shop');
  await page.getByRole('button', { name: /apply filters/i }).click();
  await page.getByLabel(/capture session/i).selectOption(sessionID);
}

test('Token, policy, live packet details, highlighting, pause, gap recovery and PCAP export', async ({ page, request }) => {
  await login(page);

  await page.getByLabel(/^policy name/i).fill('observe-web');
  await page.locator('.policy-form').getByLabel(/workload name/i).fill('web');
  await page.getByRole('button', { name: /create policy/i }).click();
  await expect(page.getByText(/policy observe-web created/i)).toBeVisible();

  await expect(page.getByText(/live connected/i)).toBeVisible();
  await request.post('/__test/publish?type=packet&sequence=9');
  const liveRow = page.getByRole('row', { name: /GET \/live\/9/ });
  await expect(liveRow).toBeVisible();
  await liveRow.click();
  await expect(page.getByRole('heading', { name: /packet 9/i })).toBeVisible();
  await page.getByRole('button', { name: /^method/i }).click();
  await page.getByRole('button', { name: /select method/i }).click();
  await expect(page.getByTestId('byte-highlight').filter({ hasText: '47 45 54' })).toBeVisible();
  await expect(page.getByTestId('byte-highlight').filter({ hasText: 'GET' })).toBeVisible();

  await page.getByRole('button', { name: /pause live/i }).click();
  await request.post('/__test/publish?type=packet&sequence=10');
  await expect(page.getByRole('button', { name: /resume live/i })).toBeVisible();
  await expect(page.getByRole('row', { name: /GET \/live\/10/ })).toHaveCount(0);
  await page.getByRole('button', { name: /resume live/i }).click();
  await expect(page.getByRole('row', { name: /GET \/live\/10/ })).toBeVisible();

  await request.post('/__test/publish?type=gap&sequence=8');
  await expect(page.getByText(/recovered live data gap/i)).toBeVisible();
  await expect(page.getByRole('row', { name: /GET \/recovered\/11/ })).toBeVisible();

  const downloadPromise = page.waitForEvent('download');
  await page.getByRole('button', { name: /export pcap/i }).click();
  const download = await downloadPromise;
  expect(download.suggestedFilename()).toBe(`kubecap-${sessionID}.pcap`);
  const bytes = await readFile((await download.path())!);
  expect([...bytes.subarray(0, 4)]).toEqual([0xd4, 0xc3, 0xb2, 0xa1]);
  await expect(page.getByText(/pcap export ready/i)).toBeVisible();

  const fallback = await request.get('/analyzer/packets');
  expect(fallback.status()).toBe(200);
  expect(await fallback.text()).toContain('id="root"');
});

test('viewtraffic-only identity receives explicit viewpayload messaging', async ({ page }) => {
  await login(page, 'viewer-token');
  const packetRow = page.getByRole('row', { name: /GET \/initial\/8/ });
  await expect(packetRow).toBeVisible();
  await packetRow.click();
  await expect(page.getByText(/viewpayload permission/i)).toBeVisible();
  await page.getByRole('button', { name: /export pcap/i }).click();
  await expect(page.getByText(/pcap export requires viewpayload permission/i)).toBeVisible();
});
