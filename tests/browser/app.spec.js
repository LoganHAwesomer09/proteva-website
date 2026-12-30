import { test, expect } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';
import { setup, openView, event } from './fixture.js';
import {MAX_IMAGE_BYTES,MAX_CHECK_BYTES} from '../../assets/checker-limits.js';

const photo={name:'screenshot.png',mimeType:'image/png',buffer:Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+aVp0AAAAASUVORK5CYII=','base64')};

test('photo-only checks submit, save once on the server, and appear in History',async({page})=>{
  const db=await setup(page); await page.goto('/app.html'); await openView(page,'checker');
  await page.locator('#checker-photo-input').setInputFiles(photo);
  await expect(page.locator('#checker-photo-preview')).toBeVisible();
  await page.locator('#checker-btn').click();
  await expect(page.locator('#checker-result')).toContainText('Assessment saved to History.');
  expect(db.checkerRequests).toHaveLength(1);
  expect(db.checkerRequests[0].message).toBe('');
  expect(db.checkerRequests[0].image.media_type).toBe('image/png');
  expect(db.writes).toBe(0);
  await expect(page.locator('#checker-photo-preview')).toBeHidden();
  await openView(page,'history');
  await expect(page.locator('#history-feed')).toContainText('A photo was checked');
  await expect(page.locator('#history-feed')).toContainText('Verify this independently');
});

test('removing or rejecting a photo does not leave an invisible attachment',async({page})=>{
  const db=await setup(page); await page.goto('/app.html'); await openView(page,'checker');
  await page.locator('#checker-photo-input').setInputFiles(photo);
  await page.getByRole('button',{name:'Remove photo'}).click();
  await expect(page.locator('#checker-input')).toHaveAttribute('required','');
  await page.locator('#checker-photo-input').setInputFiles(photo);
  await page.locator('#checker-photo-input').setInputFiles({...photo,buffer:Buffer.alloc(MAX_IMAGE_BYTES+1)});
  await expect(page.locator('#checker-result')).toContainText('no larger than 3MB');
  await expect(page.locator('#checker-photo-preview')).toBeHidden();
  await page.locator('#checker-input').fill('Check this urgent message please');
  await page.locator('#checker-btn').click();
  await expect(page.locator('#checker-result')).toContainText('Assessment saved');
  expect(db.checkerRequests[0].image).toBeUndefined();
});

test('failed history saves and non-JSON upload errors have clear messages',async({page})=>{
  const db=await setup(page); db.historySaveFail=true;
  await page.goto('/app.html'); await openView(page,'checker');
  await page.locator('#checker-input').fill('Check this urgent message please');
  await page.locator('#checker-btn').click();
  await expect(page.locator('#checker-result')).toContainText('could not be saved to History');
  await expect(page.locator('#checker-result')).toContainText('Your next step');
  await page.route('**/api/check-scam',route=>route.fulfill({status:413,contentType:'text/plain',body:'FUNCTION_PAYLOAD_TOO_LARGE'}));
  await page.locator('#checker-btn').click();
  await expect(page.locator('#checker-result')).toContainText('no larger than 3MB');
  await expect(page.locator('#checker-btn')).toBeEnabled();
});

test('local HTTP upload limit matches the handler and returns JSON errors',async({request})=>{
  const bytes=Buffer.concat([photo.buffer,Buffer.alloc(20000)]);
  const accepted=await request.post('/api/check-scam',{data:{image:{media_type:'image/png',data:bytes.toString('base64')}}});
  expect(accepted.status()).toBe(401);
  const rejected=await request.post('/api/check-scam',{data:{message:'x'.repeat(MAX_CHECK_BYTES)}});
  expect(rejected.status()).toBe(413);
  expect(await rejected.json()).toEqual({error:'This request is too large.'});
});

test('sample events stay labeled and expand correctly in a person view',async({page})=>{
  const db=await setup(page); await page.goto('/app.html');
  await page.locator('[data-action="simulate"]').click();
  await page.locator('#simulation-btn').click();
  await expect(page.locator('#simulation-dialog')).not.toBeVisible();
  expect(db.activity.at(-1).text).toMatch(/^Sample:/);
  await openView(page,'family');
  await expect(page.locator('#member-list .pill')).toHaveText('Not set up');
  await expect(page.locator('#member-list .member-info')).toContainText('3 open activity items');
  await page.locator('#member-list [data-person]').click();
  await page.locator('#person-content summary').first().click();
  await expect(page.locator('#person-content .detail').first()).toBeVisible();
  await page.locator('#person-content [data-archive]').first().click();
  await expect(page.locator('#person-content .feed-item')).toHaveCount(4);
  await expect(page.locator('#view-person')).toBeVisible();
});
test('long profile values, invalid years and database text remain safe on a phone',async({page})=>{
  const db=await setup(page);
  db.people[0].name='A'.repeat(100);
  db.activity[0].text='<img src=x onerror=alert(1)>';
  db.activity[0].icon='<img src=x onerror=alert(1)>';
  await page.setViewportSize({width:375,height:812});
  await page.goto('/app.html');
  await expect(page.locator('#dashboard-content img')).toHaveCount(0);
  expect(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth)).toBe(true);
  await openView(page,'family');
  await page.locator('[data-edit]').click();
  await page.locator('#member-birthyear').fill('1944.5');
  await page.locator('#save-member-btn').click();
  expect(db.writes).toBe(0);
  await page.locator('#member-birthyear').fill(String(new Date().getFullYear()+1));
  await page.locator('#save-member-btn').click();
  expect(db.writes).toBe(0);
  await page.locator('#member-birthyear').fill('');
  await page.locator('#member-notes').fill('N'.repeat(1000));
  await page.locator('#save-member-btn').click();
  await expect(page.locator('#member-dialog')).not.toBeVisible();
  await page.locator('#member-list [data-person]').click();
  await expect(page.locator('#person-content h1')).toHaveText('A'.repeat(100));
  expect(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth)).toBe(true);
});
test('each caregiver receives their own onboarding after an account switch',async({page})=>{
  const db=await setup(page,{empty:true}); await page.goto('/app.html');
  await page.locator('[data-action="ob-skip"]').click();
  await page.locator('#account-btn').click(); await page.locator('#account-menu [data-action="logout"]').click();
  await expect(page.locator('#auth-screen')).toBeVisible();
  db.user={...db.user,id:'33333333-3333-4333-8333-333333333333',email:'second@example.test'};
  await page.locator('#email').fill('second@example.test'); await page.locator('#password').fill('Example-test-only-42'); await page.locator('#auth-btn').click();
  await expect(page.locator('#onboarding-dialog')).toBeVisible();
  await expect(page.locator('#account-email')).toHaveText('second@example.test');
});
test('public pages and sign-in pass accessibility checks',async({page})=>{
  await setup(page,{signedOut:true});
  for(const path of ['/','/me.html','/app.html']) {
    await page.goto(path);
    const results=await new AxeBuilder({page}).analyze();
    expect(results.violations.map(v=>({id:v.id,nodes:v.nodes.map(n=>n.target)}))).toEqual([]);
  }
});


test('sign-in, signup confirmation, password visibility, and session logout',async({page})=>{
  const db=await setup(page,{signedOut:true});
  await page.goto('/app.html');
  await page.getByRole('button',{name:'Show password',exact:true}).click();
  await expect(page.locator('#password')).toHaveAttribute('type','text');
  await page.locator('#auth-toggle').click();
  db.signupConfirmation=true;
  await page.locator('#email').fill('new@example.test');
  await page.locator('#password').fill('Example-test-only-42');
  await page.locator('#password').press('Enter');
  await expect(page.locator('#auth-message')).toContainText('Check your email');
  await expect(page.locator('#auth-title')).toHaveText('Welcome back');
  await page.locator('#auth-btn').click();
  await expect(page.locator('#stat-people')).toHaveText('1');
  await page.locator('#account-btn').click();
  await page.locator('#account-menu [data-action="logout"]').click();
  await expect(page.locator('#auth-screen')).toBeVisible();
  await expect(page.locator('#dashboard-content')).toBeEmpty();
  expect(db.signedOut).toBe(true);
});
test('stopped totals include archives and are not capped by feed page size',async({page})=>{
  const db=await setup(page);
  db.activity=Array.from({length:26},(_,i)=>event(i+1,'stopped',i===25)).concat(event(99,'attention'));
  await page.goto('/app.html');
  await expect(page.locator('#stat-stopped')).toHaveText('26');
  await expect(page.locator('#stat-attention')).toHaveText('1');
  await expect(page.locator('.feed-item')).toHaveCount(20);
  await page.getByRole('button',{name:'Load more activity'}).click();
  await expect(page.locator('.feed-item')).toHaveCount(26);
  await page.locator('[data-archive="1"]').click();
  await expect(page.locator('#stat-stopped')).toHaveText('26');
  expect(db.activity.find(row=>row.id==='1').resolved).toBe(true);
  await openView(page,'history');
  await expect(page.locator('#history-feed .feed-item')).toHaveCount(2);
  await page.locator('#history-feed summary').first().click();
  await expect(page.locator('#history-feed .detail').first()).toBeVisible();
});
test('family add, edit, details and explicit removal preserve input on failed saves',async({page})=>{
  const db=await setup(page); await page.goto('/app.html'); await openView(page,'family');
  await page.locator('#view-family [data-action="add-member"]').click();
  await page.locator('#member-name').fill('Avery <img src=x onerror=alert(1)>');
  await page.locator('#member-relationship').selectOption('Other');
  await page.locator('#member-other').fill('Neighbor');
  await page.locator('#member-devices').fill('Android phone');
  await page.locator('#member-birthyear').fill('1947');
  db.fail='POST';
  await page.locator('#save-member-btn').click();
  await expect(page.locator('#member-message')).toContainText('couldn');
  await expect(page.locator('#member-name')).toHaveValue('Avery <img src=x onerror=alert(1)>');
  db.fail=null;
  await page.locator('#save-member-btn').click();
  await expect(page.locator('#member-dialog')).not.toBeVisible();
  await expect(page.locator('#member-list .member')).toHaveCount(2);
  await expect(page.locator('#member-list img')).toHaveCount(0);
  const created=db.people.at(-1);
  await page.locator('[data-edit="'+created.id+'"]').click();
  await expect(page.locator('#member-other')).toHaveValue('Neighbor');
  await page.locator('#member-name').fill('Avery');
  await page.locator('#member-notes').fill('Call together this weekend.');
  await page.locator('#save-member-btn').click();
  await page.locator('[data-person="'+created.id+'"]').click();
  await expect(page.locator('#person-content h1')).toHaveText('Avery');
  await expect(page.locator('.person-notes')).toHaveText('Call together this weekend.');
  await openView(page,'family');
  await page.locator('[data-delete="'+created.id+'"]').click();
  await page.getByRole('button',{name:'Keep member'}).click();
  expect(db.people.length).toBe(2);
  await page.locator('[data-delete="'+created.id+'"]').click();
  await page.locator('#delete-confirm').click();
  await expect(page.locator('#member-list .member')).toHaveCount(1);
});
test('onboarding supports consent, back, validation, completion, and account-scoped storage',async({page})=>{
  const db=await setup(page,{empty:true}); await page.goto('/app.html');
  await expect(page.locator('#onboarding-dialog')).toBeVisible();
  await page.locator('[data-action="ob-next"]').click();
  await page.locator('[data-action="ob-next"]').click();
  await expect(page.locator('#ob-consent-message')).toBeVisible();
  await page.locator('#ob-consent').check();
  await page.locator('[data-action="ob-next"]').click();
  await page.locator('#ob-name').fill('Sam');
  await page.locator('#ob-devices').fill('iPad');
  await page.locator('[data-action="ob-back"]').click();
  await expect(page.locator('#ob-consent')).toBeChecked();
  await page.locator('[data-action="ob-next"]').click();
  await expect(page.locator('#ob-name')).toHaveValue('Sam');
  await page.getByRole('button',{name:'Add & continue'}).click();
  await expect(page.locator('#onboarding-content')).toContainText('Device protection is not active');
  expect(db.people.length).toBe(1);
  await page.getByRole('button',{name:'Go to my dashboard'}).click();
  await expect(page.locator('#stat-people')).toHaveText('1');
  expect(await page.evaluate(()=>Object.keys(localStorage).some(key=>key.startsWith('proteva_onboarded:')))).toBe(true);
});
test('skipping onboarding stays calm and is not saved as a global preference',async({page})=>{
  await setup(page,{empty:true}); await page.goto('/app.html');
  await page.locator('[data-action="ob-skip"]').click();
  await expect(page.locator('#onboarding-dialog')).not.toBeVisible();
  await expect(page.locator('#stat-people')).toHaveText('0');
  expect(await page.evaluate(()=>localStorage.getItem('proteva_onboarded'))).toBe(null);
});
test('load errors do not claim safety, mutations do not silently succeed',async({page})=>{
  const db=await setup(page); db.fail='GET'; await page.goto('/app.html');
  await expect(page.locator('#dashboard-content')).toContainText('couldn');
  await expect(page.locator('#stat-stopped')).toHaveCount(0);
  db.fail=null; await page.getByRole('button',{name:'Try again',exact:true}).click();
  await expect(page.locator('#stat-stopped')).toHaveText('2');
  db.fail='PATCH'; await page.locator('[data-archive="1"]').click();
  await expect(page.locator('#toast')).toContainText('couldn');
  expect(db.activity[0].resolved).toBe(false);
});
test('scam checker handles success, server failure and malformed output',async({page})=>{
  const db=await setup(page); await page.goto('/app.html'); await openView(page,'checker');
  await page.locator('#checker-input').fill('Your account is locked. Send a payment right away.');
  await page.locator('#checker-btn').click();
  await expect(page.locator('#checker-result')).toContainText('Verify this independently');
  await expect(page.locator('#checker-result')).toContainText('Your next step');
  db.checkerFail=true;
  await page.locator('#checker-btn').click();
  await expect(page.locator('#checker-result')).toContainText('couldn');
  await expect(page.locator('#checker-btn')).toBeEnabled();
  db.checkerFail=false; db.checkerMalformed=true;
  await page.locator('#checker-btn').click();
  await expect(page.locator('#checker-result')).toContainText('couldn');
});
test('scam checker explains short burst limits and daily limits differently',async({page})=>{
  const db=await setup(page); await page.goto('/app.html'); await openView(page,'checker');
  await page.locator('#checker-input').fill('Your account is locked. Send a payment right away.');
  db.checkerLimit='burst';
  await page.locator('#checker-btn').click();
  await expect(page.locator('#checker-result')).toContainText('wait a minute');
  db.checkerLimit='daily';
  await page.locator('#checker-btn').click();
  await expect(page.locator('#checker-result')).toContainText('try again tomorrow');
  await expect(page.locator('#checker-btn')).toBeEnabled();
});
test('sidebar shows today\'s checks and updates after each check',async({page})=>{
  const db=await setup(page); await page.goto('/app.html'); await openView(page,'checker');
  const card=page.locator('#usage-card');
  await expect(card).toBeVisible();
  await expect(page.locator('#usage-count')).toHaveText('5 of 5 left');
  await expect(page.locator('#usage-plan')).toHaveText('Free plan');
  await expect(page.locator('#usage-reset')).toContainText('Resets at');
  await page.locator('#checker-input').fill('Your account is locked. Send a payment right away.');
  await page.locator('#checker-btn').click();
  await expect(page.locator('#checker-result')).toContainText('Verify this independently');
  await expect(page.locator('#usage-count')).toHaveText('4 of 5 left');
  await expect(page.locator('#usage-meter')).toHaveAttribute('aria-valuenow','1');
  db.usage.used_today=5; db.checkerLimit='daily';
  await page.locator('#checker-btn').click();
  await expect(page.locator('#usage-count')).toHaveText('All 5 used');
  await expect(card).toHaveClass(/used-up/);
  await page.locator('#checker-result [data-action="upgrade"]').click();
  await expect(page.locator('#upgrade-dialog')).toBeVisible();
});
test('upgrade dialog lists plan limits and records interest without charging',async({page})=>{
  const db=await setup(page); db.interest=['shield']; await page.goto('/app.html');
  if (await page.locator('#mobile-menu').isVisible()) await page.locator('#mobile-menu').click();
  await page.locator('#usage-card [data-action="upgrade"]').click();
  const dialog=page.locator('#upgrade-dialog');
  await expect(dialog).toContainText('25 scam checks a day');
  await expect(dialog).toContainText('$20 / month');
  await expect(dialog.locator('.upgrade-plan').nth(0)).toContainText('5 scam checks a day · protects 1 loved one');
  await expect(dialog.locator('.upgrade-plan').nth(0)).not.toContainText('devices');
  await expect(dialog.locator('.upgrade-plan').nth(1)).toContainText('protects up to 2 loved ones · 2 protected devices each');
  await expect(dialog.locator('.upgrade-plan').nth(3)).toContainText('Unlimited scam checks · protects up to 10 loved ones · 5 protected devices each');
  await expect(dialog.locator('.upgrade-plan').nth(3)).not.toContainText('300');
  await expect(dialog.locator('.upgrade-plan.current')).toContainText('Free');
  await expect(dialog.locator('.upgrade-plan').nth(3)).toContainText('let you know');
  await dialog.locator('[data-notify-plan="family"]').click();
  await expect(page.locator('#upgrade-message')).toContainText('Nothing has been charged');
  await expect(dialog.locator('[data-notify-plan="family"]')).toHaveCount(0);
  expect(db.interest).toEqual(['shield','family']);
  await dialog.locator('[data-close="upgrade-dialog"]').click();
  await expect(dialog).toBeHidden();
});
test('unlimited plans show checks used instead of a countdown',async({page})=>{
  const db=await setup(page); db.usage={plan:'shield',plan_name:'Shield',daily_limit:300,used_today:12,unlimited:true};
  await page.goto('/app.html');
  await expect(page.locator('#usage-count')).toHaveText('Unlimited · 12 used');
  await expect(page.locator('#usage-meter')).toHaveAttribute('aria-valuetext','12 checks used today');
});
test('adding a family member past the plan limit explains the limit and keeps the form',async({page})=>{
  const db=await setup(page); db.memberLimit=1; await page.goto('/app.html'); await openView(page,'family');
  await page.locator('#view-family [data-action="add-member"]').click();
  await page.locator('#member-name').fill('Walter');
  await page.locator('#member-form button[type="submit"]').click();
  await expect(page.locator('#member-message')).toContainText('Your Free plan protects 1 loved one.');
  await expect(page.locator('#member-message')).toContainText('larger plan');
  await expect(page.locator('#member-name')).toHaveValue('Walter');
  expect(db.people).toHaveLength(1);
});
test('a usage failure hides the card without breaking the app',async({page})=>{
  const db=await setup(page); db.usageFail=true; await page.goto('/app.html');
  await expect(page.locator('#dashboard-content')).not.toBeEmpty();
  await expect(page.locator('#usage-card')).toBeHidden();
});
test('link checks explain look-alike addresses and stay visible at the daily limit',async({page})=>{
  const db=await setup(page); await page.goto('/app.html'); await openView(page,'checker');
  db.links=[
    {domain:'paypa1-secure.com',risk:'high',impersonates:'paypal.com',signals:['brand-lookalike','bait-words']},
    {domain:'bit.ly',risk:'medium',impersonates:null,signals:['shortened']},
    {domain:'icloud.com',risk:'low',impersonates:null,signals:[]},
    {domain:'<img src=x onerror=alert(1)>',risk:'high',impersonates:null,signals:['ip-address']},
    {domain:'bad.example',risk:'high',impersonates:null,signals:['made-up-signal']}
  ];
  await page.locator('#checker-input').fill('Your PayPal is locked. Verify at paypa1-secure.com');
  await page.locator('#checker-btn').click();
  const report=page.locator('#checker-result .link-report');
  await expect(report).toContainText('Links in this message');
  await expect(report.locator('.link-item.high').first()).toContainText('This is not paypal.com');
  await expect(report).toContainText('imitates a well-known company');
  await expect(report.locator('.link-item.medium')).toContainText('Be careful');
  await expect(report.locator('.link-item.low')).toContainText('No address warnings');
  await expect(report.locator('img')).toHaveCount(0);
  await expect(report).not.toContainText('bad.example');
  db.checkerLimit='daily';
  await page.locator('#checker-btn').click();
  await expect(page.locator('#checker-result')).toContainText('try again tomorrow');
  await expect(page.locator('#checker-result .link-report')).toContainText('paypa1-secure.com');
});
test('look-alike links are flagged instantly while typing, without using a check',async({page})=>{
  const db=await setup(page); await page.goto('/app.html'); await openView(page,'checker');
  const preview=page.locator('#checker-link-preview');
  await page.locator('#checker-input').fill('Your PayPal is locked. Verify at paypa1-secure.com/login');
  await expect(preview).toBeVisible();
  await expect(preview).toContainText('warning signs');
  await expect(preview).toContainText('paypa1-secure.com');
  await expect(preview).toContainText('This is not paypal.com');
  await page.locator('#checker-input').fill('See the photos at https://www.icloud.com');
  await expect(preview).toBeHidden();
  await page.locator('#checker-input').fill('Open https://bit.ly/3xYz and http://192.168.4.20/office');
  await expect(preview.locator('.link-item')).toHaveCount(2);
  expect(db.checkerRequests.length).toBe(0);
  expect(db.usage.used_today).toBe(0);
  db.links=[]; await page.locator('#checker-btn').click();
  await expect(page.locator('#checker-result')).toContainText('Verify this independently');
  await expect(preview).toBeHidden();
});
test('password confirmation and dark mode work across navigation and reload',async({page})=>{
  await setup(page); await page.goto('/app.html'); await openView(page,'settings');
  await page.locator('#new-password').fill('Example-password-only');
  await page.locator('#confirm-password').fill('Different-example-password');
  await page.locator('#password-btn').click();
  await expect(page.locator('#password-message')).toContainText('don');
  await page.locator('#confirm-password').fill('Example-password-only');
  await page.locator('#password-btn').click();
  await expect(page.locator('#password-message')).toContainText('updated');
  await page.locator('#theme-toggle').check();
  await expect(page.locator('html')).toHaveAttribute('data-theme','dark');
  await openView(page,'family');
  await page.locator('#view-family [data-action="add-member"]').click();
  expect(await page.locator('#member-dialog').evaluate(el=>getComputedStyle(el).backgroundColor)).not.toBe('rgb(255, 255, 255)');
  await page.keyboard.press('Escape');
  await expect(page.locator('#member-dialog')).not.toBeVisible();
  await page.reload();
  await expect(page.locator('html')).toHaveAttribute('data-theme','dark');
});
test('homepage pricing shows four plans, lifts on hover, and adds no buttons when signed out',async({page})=>{
  await setup(page,{signedOut:true}); await page.goto('/');
  const cards=page.locator('#pricing .plan');
  await expect(cards).toHaveCount(4);
  await expect(cards.nth(0)).toContainText('$0');
  await expect(cards.nth(0)).toContainText('5 AI scam checks a day');
  await expect(cards.nth(0)).toContainText('Protect 1 loved one');
  await expect(cards.nth(1)).toContainText('2 devices each');
  await expect(page.locator('#pricing .plans-note')).toContainText('caregiver account is always included');
  await page.waitForTimeout(300);
  await expect(page.locator('#pricing .plan-action:visible')).toHaveCount(0);
  await expect(page.locator('#pricing .plan.current')).toHaveCount(0);
  await cards.nth(2).hover();
  await expect.poll(()=>cards.nth(2).evaluate(el=>getComputedStyle(el).transform)).not.toBe('none');
});
test('signed-in homepage highlights the current plan and links larger plans to the app plan list',async({page})=>{
  const db=await setup(page); db.usage={plan:'home',plan_name:'Home',daily_limit:25,used_today:0,unlimited:false};
  await page.goto('/');
  const current=page.locator('#pricing .plan.current');
  await expect(current).toHaveAttribute('data-plan','home');
  await expect(current).toContainText('Your current plan');
  await expect(page.locator('#pricing [data-plan="free"] .plan-action')).toBeHidden();
  const upgrade=page.locator('#pricing [data-plan="family"] .plan-action a');
  await expect(upgrade).toHaveText('Upgrade to Family');
  await expect(page.locator('#pricing [data-plan="shield"] .plan-action a')).toHaveText('Upgrade to Shield');
  await upgrade.click();
  await expect(page.locator('#upgrade-dialog')).toBeVisible();
  await expect(page.locator('[data-notify-plan="family"]')).toBeFocused();
  await expect(page.locator('#upgrade-dialog .upgrade-plan.current')).toContainText('Home');
  expect(new URL(page.url()).search).toBe('');
});
test('homepage waitlist supports failure, retry and duplicate-submit protection',async({page})=>{
  const db=await setup(page,{signedOut:true}); db.waitlistFail=true;
  await page.goto('/');
  await expect(page.locator('#proteva-gate')).toHaveCount(0);
  await page.locator('#waitlist-email').fill('preview@example.test');
  await page.locator('#waitlist-email').press('Enter');
  await expect(page.locator('#waitlist-message')).toContainText('couldn');
  db.waitlistFail=false;
  await page.locator('#join-btn').click();
  await expect(page.locator('#waitlist-message')).toContainText('on the list');
  await expect(page.locator('#waitlist-form')).not.toBeVisible();
  expect(db.writes).toBe(2);
});
test('keyboard dialogs and accessibility checks cover light and dark interfaces',async({page})=>{
  await setup(page); await page.goto('/app.html'); await expect(page.locator('#stat-people')).toHaveText('1');
  for (const view of ['dashboard','family','checker','settings','help']) {
    await openView(page,view);
    await expect(page.locator('#view-'+view+' .loading:visible')).toHaveCount(0);
    const results=await new AxeBuilder({page}).analyze();
    expect(results.violations.map(v=>({id:v.id,nodes:v.nodes.map(n=>n.target)}))).toEqual([]);
  }
  await openView(page,'settings'); await page.locator('#theme-toggle').check();
  await openView(page,'family'); await page.locator('#view-family [data-action="add-member"]').click();
  await expect(page.locator('#member-dialog')).toBeVisible();
  const results=await new AxeBuilder({page}).analyze();
  expect(results.violations.map(v=>({id:v.id,nodes:v.nodes.map(n=>n.target)}))).toEqual([]);
  await page.keyboard.press('Escape');
  await expect(page.locator('#view-family [data-action="add-member"]')).toBeFocused();
});
for (const width of [1440,1024,768,430,375]) {
  test('responsive visual check at '+width+'px',async({page},testInfo)=>{
    const errors=[]; page.on('pageerror',error=>errors.push(error.message));
    page.on('console',entry=>{ if(entry.type()==='error') errors.push(entry.text()); });
    await setup(page);
    await page.setViewportSize({width,height:900});
    await page.goto('/app.html'); await expect(page.locator('#stat-people')).toHaveText('1');
    for (const view of ['dashboard','family','history','checker','settings','help']) {
      await openView(page,view);
      await expect(page.locator('#view-'+view+' .loading:visible')).toHaveCount(0);
      expect(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth)).toBe(true);
    }
    await openView(page,'dashboard');
    await page.screenshot({path:testInfo.outputPath('overview-'+width+'.png'),fullPage:true});
    await openView(page,'family'); await page.locator('#view-family [data-action="add-member"]').click();
    expect(await page.locator('#member-dialog').evaluate(el=>el.scrollWidth<=el.clientWidth)).toBe(true);
    await page.screenshot({path:testInfo.outputPath('member-'+width+'.png')});
    await page.keyboard.press('Escape');
    await openView(page,'settings'); await page.locator('#theme-toggle').check(); await openView(page,'dashboard');
    await page.screenshot({path:testInfo.outputPath('dark-'+width+'.png'),fullPage:true});
    await page.goto('/');
    expect(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth)).toBe(true);
    await page.screenshot({path:testInfo.outputPath('home-'+width+'.png'),fullPage:true});
    await page.goto('/me.html');
    expect(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth)).toBe(true);
    expect(errors).toEqual([]);
  });
}

test('caregivers can create an iPhone setup link, see its status, and remove a device',async({page},testInfo)=>{
  const db=await setup(page); await page.goto('/app.html');
  await openView(page,'family');
  await page.locator('#member-list [data-person]').click();
  await expect(page.locator('#person-content')).toContainText('normal browsing is never recorded');
  await page.locator('[data-device-setup]').click();
  await expect(page.locator('#device-dialog')).toBeVisible();
  await expect(page.locator('#device-link')).toHaveValue(/^https:\/\/getproteva\.com\/setup\.html#c{43}$/);
  await expect(page.locator('#device-intro')).toContainText('Rose');
  await expect(page.locator('#device-status')).toContainText('Waiting for them');
  await expect(page.locator('#device-qr svg path')).toHaveCount(1);
  for (const [name,width] of [['desktop',1280],['phone',375]]) {
    await page.setViewportSize({width,height:900});
    expect(await page.locator('#device-dialog').evaluate(el=>el.scrollWidth<=el.clientWidth)).toBe(true);
    await page.screenshot({path:testInfo.outputPath('device-setup-'+name+'.png')});
  }
  await page.setViewportSize({width:1280,height:900});
  expect(db.pairRequests[0]).toEqual({action:'create',personId:db.people[0].id});
  expect((await new AxeBuilder({page}).include('#device-dialog').analyze()).violations).toEqual([]);
  await page.locator('[data-close="device-dialog"]').click();
  await expect(page.locator('.device')).toContainText('Waiting for setup');
  await page.getByRole('button',{name:'Show link'}).click();
  await expect(page.locator('#device-link')).toHaveValue(/#c{43}$/);
  db.setupState='downloaded';
  await expect(page.locator('#device-status')).toContainText('Downloaded. Now install it',{timeout:9000});
  db.setupState='protected';
  await expect(page.locator('#device-status')).toContainText('Rose is all set',{timeout:9000});
  await expect(page.locator('#device-share')).toBeHidden();
  await page.locator('[data-close="device-dialog"]').click();
  db.devices[0].activated_at=new Date().toISOString(); db.devices[0].last_seen_at=db.devices[0].activated_at;
  await openView(page,'family'); await page.locator('#member-list [data-person]').click();
  await expect(page.locator('.device')).toContainText('Protected');
  await expect(page.locator('.person-header .pill')).toHaveText('Scam-site protection on');
  page.once('dialog',dialog=>dialog.accept());
  await page.locator('[data-device-remove]').click();
  await expect(page.locator('.device')).toHaveCount(0);
  expect(db.pairRequests[1]).toEqual({action:'remove',installationId:db.devices[0].id});
});
test('family and overview show who is protected, who has gone quiet, and nothing when unknown',async({page},testInfo)=>{
  const db=await setup(page), now=new Date().toISOString(), old=new Date(Date.now()-5*86400000).toISOString();
  await page.goto('/app.html'); await expect(page.locator('#dashboard-content')).toContainText('no devices protected yet');
  await openView(page,'family'); db.activity.length=0;
  db.devices.push({id:'d1',person_id:db.people[0].id,label:'iPhone',created_at:old,activated_at:old,last_seen_at:now,setup_expires_at:old});
  await openView(page,'dashboard'); await expect(page.locator('#dashboard-content')).toContainText('1 with scam-site protection');
  await openView(page,'family'); await expect(page.locator('#member-list .pill')).toHaveText('Protected');
  db.devices[0].last_seen_at=old;
  await openView(page,'dashboard'); await openView(page,'family'); await expect(page.locator('#member-list .pill')).toHaveText('Check device');
  await page.locator('#member-list [data-person]').click();
  await expect(page.locator('.device')).toContainText('Not heard from since');
  await expect(page.locator('.person-header .pill')).toHaveText('Not heard from lately');
  db.devicesFail=true;
  await openView(page,'family'); await expect(page.locator('#member-list .member')).toHaveCount(1);
  await expect(page.locator('#member-list .pill')).toHaveCount(0);
  await openView(page,'help');
  for (const item of await page.locator('#view-help details').all()) await item.locator('summary').click();
  await expect(page.locator('#view-help')).toContainText('Android phones and computers aren\u2019t supported yet');
  await expect(page.locator('#view-help')).not.toContainText('still being built');
  expect((await new AxeBuilder({page}).include('#view-help').analyze()).violations).toEqual([]);
  await page.screenshot({path:testInfo.outputPath('help-desktop.png'),fullPage:true});
  await page.setViewportSize({width:375,height:800});
  expect(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth)).toBe(true);
  await page.goto('/me.html'); await page.screenshot({path:testInfo.outputPath('me-phone.png'),fullPage:true});
});
test('Free accounts are offered plans instead of a setup link',async({page})=>{
  const db=await setup(page); db.pairResponse={status:403,body:{reason:'plan',error:'Device protection is included with the Home, Family and Shield plans.'}};
  await page.goto('/app.html');
  await openView(page,'family');
  await page.locator('#member-list [data-person]').click();
  await page.locator('[data-device-setup]').click();
  await expect(page.locator('#upgrade-dialog')).toBeVisible();
  await expect(page.locator('#device-dialog')).not.toBeVisible();
  await expect(page.locator('#toast')).toContainText('Home, Family and Shield');
});
test('pages and scripts all ask for the same version, so updates never mix old and new files',async({page})=>{
  const asked=[]; page.on('request',request=>{ const url=new URL(request.url()); if (/^\/assets\/.*\.(js|css)$/.test(url.pathname)) asked.push(url); });
  await setup(page); await page.goto('/app.html'); await expect(page.locator('#dashboard-content .stats')).toBeVisible();
  expect(asked.length).toBeGreaterThan(5);
  expect(new Set(asked.map(url=>url.searchParams.get('v'))).size).toBe(1);
  expect(asked[0].searchParams.get('v')).toMatch(/^[0-9a-f]{10}$/);
  expect(new Set(asked.map(url=>url.pathname)).size).toBe(asked.length);
});
test('scam alert emails default to right away, save a new choice, and roll back on failure',async({page})=>{
  const db=await setup(page);
  await page.goto('/app.html');
  await openView(page,'settings');
  await expect(page.locator('#alert-settings')).toBeEnabled();
  await expect(page.getByRole('radio',{name:/Email me right away/})).toBeChecked();
  await expect(page.locator('#view-settings')).toContainText('add alerts@getproteva.com to your contacts');
  await page.getByRole('radio',{name:/One daily summary/}).check();
  await expect(page.locator('#alert-message')).toContainText('one summary email each morning');
  expect(db.alerts).toBe('daily');
  db.alertsFail=true;
  await page.getByRole('radio',{name:/Don.t email me/}).click(); // not check(): the rollback can win the race
  await expect(page.locator('#alert-message')).toContainText('couldn\u2019t save');
  await expect(page.getByRole('radio',{name:/One daily summary/})).toBeChecked();
  await page.reload(); await openView(page,'settings');
  await expect(page.getByRole('radio',{name:/One daily summary/})).toBeChecked();
});
test('deleting an account needs the right password, then signs out and clears the session',async({page},testInfo)=>{
  const db=await setup(page); await page.goto('/app.html');
  await openView(page,'settings');
  await page.getByRole('button',{name:'Delete my account'}).click();
  await expect(page.locator('#account-delete-dialog')).toContainText('can\u2019t be undone');
  expect((await new AxeBuilder({page}).include('#account-delete-dialog').analyze()).violations).toEqual([]);
  for (const [name,width] of [['desktop',1280],['phone',375]]) {
    await page.setViewportSize({width,height:800});
    expect(await page.locator('#account-delete-dialog').evaluate(el=>el.scrollWidth<=el.clientWidth)).toBe(true);
    await page.screenshot({path:testInfo.outputPath('account-delete-'+name+'.png')});
  }
  await page.setViewportSize({width:1280,height:800});
  await page.getByRole('button',{name:'Keep my account'}).click();
  await expect(page.locator('#account-delete-dialog')).not.toBeVisible();
  await page.getByRole('button',{name:'Delete my account'}).click();
  await page.locator('#account-delete-password').fill('wrong-password');
  await page.locator('#account-delete-btn').click();
  await expect(page.locator('#account-delete-message')).toContainText('has not been deleted');
  expect(db.accountDeleted).toBeUndefined();
  await page.locator('#account-delete-password').fill('Example-test-only-42');
  await page.locator('#account-delete-btn').click();
  await expect(page.locator('#auth-message')).toContainText('have been deleted');
  await expect(page.locator('#app-shell')).toBeHidden();
  expect(db.accountDeleted).toBe(true);
  expect(await page.evaluate(()=>localStorage.getItem('sb-njjhioejdqjwpeblrewb-auth-token'))).toBeNull();
});
const SAFARI='Mozilla/5.0 (iPhone; CPU iPhone OS 18_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Mobile/15E148 Safari/604.1';
test('the loved one setup page needs the full link and their consent',async({browser})=>{
  const page=await browser.newPage({userAgent:SAFARI});
  await page.goto('/setup.html');
  await expect(page.locator('#setup-missing')).toBeVisible();
  await expect(page.locator('#setup-form')).toBeHidden();
  await page.goto('/setup.html#'+'d'.repeat(43));
  await expect(page.locator('#setup-form')).toBeVisible();
  await expect(page.locator('#setup-button')).toBeDisabled();
  await page.locator('#setup-consent').check();
  await expect(page.locator('#setup-button')).toBeEnabled();
  await page.close();
});
test('the setup page follows the phone from download to protected, and explains expired links and other devices',async({browser},testInfo)=>{
  const context=await browser.newContext({userAgent:SAFARI,viewport:{width:375,height:800}}), page=await context.newPage();
  let step='waiting';
  await context.route('**/api/device-status',route=>route.fulfill({status:200,contentType:'application/json',body:JSON.stringify({state:step})}));
  await context.route('**/api/device-profile**',route=>route.fulfill({status:204}));
  await page.goto('/setup.html#'+'f'.repeat(43));
  await expect(page.locator('#setup-next')).toBeHidden();
  await page.locator('#setup-consent').check(); await page.locator('#setup-button').click();
  await expect(page.locator('#setup-next')).toBeVisible();
  await expect(page.locator('#setup-button')).toHaveText('Download again');
  expect((await new AxeBuilder({page}).analyze()).violations).toEqual([]);
  await page.screenshot({path:testInfo.outputPath('setup-install.png'),fullPage:true});
  step='protected';
  await expect(page.locator('#setup-done')).toBeVisible({timeout:9000});
  await expect(page.locator('#setup-form')).toBeHidden(); await expect(page.locator('#setup-next')).toBeHidden();
  await page.screenshot({path:testInfo.outputPath('setup-done.png'),fullPage:true});
  step='gone'; await page.reload();
  await expect(page.locator('#setup-gone')).toBeVisible(); await expect(page.locator('#setup-form')).toBeHidden();
  await context.close();
  const computer=await browser.newPage();
  await computer.goto('/setup.html#'+'f'.repeat(43));
  await expect(computer.locator('#setup-computer')).toBeVisible(); await expect(computer.locator('#setup-form')).toBeHidden();
  await computer.close();
});
test('the setup page asks iPhone users in other browsers to switch to Safari, and opens the profile as a link',async({browser})=>{
  const chrome=await browser.newPage({userAgent:'Mozilla/5.0 (iPhone; CPU iPhone OS 18_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/131.0 Mobile/15E148 Safari/604.1'});
  await chrome.goto('/setup.html#'+'e'.repeat(43));
  await expect(chrome.locator('#setup-safari')).toBeVisible();
  await expect(chrome.locator('#setup-form')).toBeHidden();
  await chrome.close();
  const safari=await browser.newPage({userAgent:'Mozilla/5.0 (iPhone; CPU iPhone OS 18_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Mobile/15E148 Safari/604.1'});
  await safari.goto('/setup.html#'+'e'.repeat(43));
  await expect(safari.locator('#setup-safari')).toBeHidden();
  await safari.locator('#setup-consent').check();
  const request=safari.waitForRequest(req=>req.url().includes('/api/device-profile'));
  await safari.locator('#setup-button').click();
  const sent=await request;
  expect(sent.method()).toBe('GET');
  expect(new URL(sent.url()).searchParams.get('code')).toBe('e'.repeat(43));
  await safari.close();
});
