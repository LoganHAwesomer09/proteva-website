import {test} from 'node:test';
import assert from 'node:assert/strict';
import {checkLive} from '../scripts/healthcheck.mjs';

function healthy(url,options) {
  assert.ok(!options.headers?.Authorization);
  if (url.includes('/auth/v1/settings')) return Response.json({external:{email:true},mailer_autoconfirm:true});
  if (url.includes('/rpc/')) return Response.json({code:'42501'},{status:401});
  if (url.includes('/api/')) return Response.json({error:'Sign in'},{status:401});
  if (url.includes('scam_check_plans')) return Response.json(['free','home','family','shield'].map(plan=>({plan})));
  if (url.includes('/rest/')) { assert.ok(url.includes('limit=0')); return Response.json([]); }
  return new Response('OK');
}
test('live checks make no authenticated or paid calls and report launch warnings',async()=>{
  const report=await checkLive(healthy);
  assert.ok(report.checks.every(c=>c.ok));
  assert.equal(report.warnings.length,1);
});
test('missing catalog or usage function fails the release check',async()=>{
  const report=await checkLive((url,options)=>url.includes('scam_check_plans') || url.includes('/rpc/')
    ?Response.json({code:'PGRST202'},{status:404}):healthy(url,options));
  assert.equal(report.checks.filter(c=>!c.ok).length,2);
});
test('network failures are reported without leaking response details',async()=>{
  const report=await checkLive(()=>{throw new Error('sensitive network detail');});
  assert.ok(report.checks.every(c=>!c.ok));
  assert.ok(!JSON.stringify(report).includes('sensitive network detail'));
});
