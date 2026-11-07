import { test, expect } from '@playwright/test';

test('collapsed header keeps live state visible and reports lost connection', async ({ page }) => {
  let offline=false;
  await page.route('**/api/live/status', async route => {
    if (offline) return route.abort();
    return route.fulfill({json:{status:'running',mode:'live',packets:12,advertisements:4,items:[],containment:{reason:'Not configured'}}});
  });
  await page.goto('/');
  const live=page.getByRole('region',{name:'Live monitoring'});
  await expect(live.getByText('Monitoring now',{exact:true})).toBeVisible();
  await expect(live.getByRole('button',{name:'Expand live monitoring'})).toHaveAttribute('aria-expanded','false');
  await live.getByRole('button',{name:'Expand live monitoring'}).click();
  await expect(live.getByRole('button',{name:'Stop',exact:true})).toBeEnabled();
  await live.getByRole('button',{name:'Collapse live monitoring'}).click();
  await expect(live.getByText('Monitoring now',{exact:true})).toBeVisible();
  offline=true;
  await expect(live.getByText('Status unavailable',{exact:true})).toBeVisible();
  await expect(live.getByText('Monitoring now',{exact:true})).toHaveCount(0);
});

test('registry, labelled replay, audit, and unchanged upload workflow', async ({ page }) => {
  const errors=[];page.on('pageerror', e => errors.push(e.message));
  await page.goto('/');
  const live=page.getByRole('region',{name:'Live monitoring'});
  await expect(live.getByText('Live detection requirements',{exact:true})).toBeHidden();
  await expect(live.getByText('Not monitoring',{exact:true})).toBeVisible();
  await live.getByRole('button',{name:'Expand live monitoring'}).click();
  await expect(live.getByText('Live detection requirements',{exact:true})).toBeVisible();
  await expect(live.getByText(/Trained detection model: Detected/)).toBeVisible({timeout:30000});
  await expect(live.getByRole('button',{name:'Start live',exact:true})).toBeDisabled();
  await live.getByText('Trusted AP registry (0)',{exact:true}).click();
  await live.getByLabel('Trusted SSID',{exact:true}).fill('FYP test');
  await live.getByLabel('Trusted BSSID',{exact:true}).fill('02:11:22:33:44:55');
  await live.getByRole('button',{name:'Save trusted AP'}).click();
  await expect(live.getByText(/FYP test · 02:11:22:33:44:55/)).toBeVisible();
  await live.getByRole('checkbox').check();
  await live.getByRole('button',{name:'Replay sample PCAP'}).click();
  await expect(live.getByText('Replay uses a bundled saved PCAP. It is not a scan of your current Wi-Fi.')).toBeVisible();
  await expect(live.getByText('Replay completed',{exact:true})).toBeVisible({timeout:45000});
  await live.getByText('Audit log and containment',{exact:true}).click();
  await live.getByRole('button',{name:'Refresh audit log'}).click();
  await expect(live.getByText(/· monitor_ended/).first()).toBeVisible();
  await page.getByRole('button',{name:'Load sample',exact:true}).click();
  await expect(page.getByText('Analysis complete · 100 packets processed.')).toBeVisible();
  expect(errors).toEqual([]);
});
