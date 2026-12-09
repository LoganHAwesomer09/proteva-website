import { test } from 'node:test';
import assert from 'node:assert/strict';
import handler from '../api/check-scam.js';
import demo from '../api/generate-threat.js';
import pair from '../api/device-pair.js';
import deviceEvent from '../api/device-event.js';
import {tokenHash} from '../lib/device.js';
import {parseAssessment,withinRateLimit} from '../lib/server.js';

function response() {
  return {code:200,headers:{},body:null,setHeader(k,v){this.headers[k]=v;},status(n){this.code=n;return this;},json(value){this.body=value;return this;}};
}
function request(body={message:'Please send a payment urgently.'},headers={}) {
  return {method:'POST',headers:{'content-type':'application/json',authorization:'Bearer test-session-token',...headers},body};
}
function mockFetch(t,options={}) {
  const calls=[];
  t.mock.method(globalThis,'fetch',async(url,init)=>{
    calls.push({url:String(url),init});
    if (String(url).includes('/auth/v1/user')) return new Response(JSON.stringify(options.authInvalid?{message:'Invalid token'}:{id:options.userId || 'test-user',email:'caregiver@example.test',is_anonymous:!!options.anonymous}),{status:options.authInvalid?401:200,headers:{'Content-Type':'application/json'}});
    if (options.reject) throw new Error('private provider error');
    return new Response(JSON.stringify(options.providerError?{error:'private provider error'}:{content:[{type:'text',text:options.text || JSON.stringify({verdict:'caution',headline:'Check this independently',why:'The request asks for urgent payment.',whatToDo:'Contact the sender using a number you already trust.'})}]}),{status:options.providerError?429:200,headers:{'Content-Type':'application/json'}});
  });
  return calls;
}
test('only POST is allowed and responses cannot be cached',async()=>{
  const res=response(); await handler({method:'GET',headers:{}},res);
  assert.equal(res.code,405); assert.equal(res.headers.Allow,'POST'); assert.equal(res.headers['Cache-Control'],'no-store');
});
test('malformed JSON, arrays, nonstrings, short, and oversized inputs fail before provider access',async t=>{
  const calls=mockFetch(t);
  for (const body of ['{',[],{message:{}},{message:' '},{message:'a'.repeat(4001)}]) {
    const res=response(); await handler(request(body),res); assert.equal(res.code,400);
  }
  assert.equal(calls.length,0);
});
test('non-JSON content type is rejected',async()=>{
  const res=response(); await handler(request({message:'hello'},{'content-type':'text/plain'}),res); assert.equal(res.code,415);
});
test('missing auth is rejected without a provider call',async t=>{
  const calls=mockFetch(t); const res=response();
  await handler(request({message:'hello'},{authorization:''}),res); assert.equal(res.code,401); assert.equal(calls.length,0);
});
test('invalid tokens and anonymous accounts are rejected',async t=>{
  for(const options of [{authInvalid:true},{anonymous:true}]) {
    const calls=mockFetch(t,options),res=response(); await handler(request(),res);
    assert.equal(res.code,401); assert.equal(calls.length,1); t.mock.restoreAll();
  }
});
test('authenticated checks return only validated output and isolate message from system instructions',async t=>{
  process.env.ANTHROPIC_API_KEY='test-placeholder';
  const calls=mockFetch(t),res=response(); await handler(request(),res);
  assert.equal(res.code,200); assert.equal(res.body.result.verdict,'caution');
  const sent=JSON.parse(calls[1].init.body);
  assert.ok(sent.system.includes('UNTRUSTED DATA'));
  assert.deepEqual(sent.messages[0].content,[{type:'text',text:request().body.message}]);
  assert.ok(!JSON.stringify(res.body).includes('test-placeholder'));
  delete process.env.ANTHROPIC_API_KEY;
});
test('missing provider configuration returns a safe unavailable response',async t=>{
  delete process.env.ANTHROPIC_API_KEY; mockFetch(t);
  const res=response(); await handler(request(),res); assert.equal(res.code,503);
  assert.ok(!JSON.stringify(res.body).includes('API_KEY'));
});
test('provider failure, thrown timeout, and invalid model output never leak details',async t=>{
  process.env.ANTHROPIC_API_KEY='test-placeholder';
  for(const options of [{providerError:true},{reject:true},{text:'not JSON'},{text:'{"verdict":"safe","headline":{},"why":"a","whatToDo":"b"}'}]) {
    mockFetch(t,options); const res=response(); await handler(request(),res);
    assert.equal(res.code,502); assert.ok(!JSON.stringify(res.body).includes('private provider error')); t.mock.restoreAll();
  }
  delete process.env.ANTHROPIC_API_KEY;
});
test('verdict shape is strict, including unknown tags and malformed fields',()=>{
  assert.throws(()=>parseAssessment('{"verdict":"unknown","headline":"a","why":"b","whatToDo":"c"}'));
  assert.throws(()=>parseAssessment('null'));
  assert.throws(()=>parseAssessment('{"verdict":"safe","headline":"","why":"b","whatToDo":"c"}'));
});
test('rate limiter rejects bursts and permits the next window',()=>{
  for(let i=0;i<10;i++) assert.equal(withinRateLimit('rate-test',response(),1000),true);
  const res=response(); assert.equal(withinRateLimit('rate-test',res,1000),false);
  assert.equal(res.code,429); assert.equal(res.headers['Retry-After'],'60');
  assert.equal(withinRateLimit('rate-test',response(),61001),true);
});
test('sample endpoint requires sign-in and makes no AI request',async t=>{
  const calls=mockFetch(t,{userId:'demo-test'}),res=response();
  await demo(request({}),res); assert.equal(res.code,200);
  assert.ok(res.body.text.startsWith('Sample:')); assert.equal(calls.length,1);
});

const personId='11111111-1111-4111-8111-111111111111';
const installationId='22222222-2222-4222-8222-222222222222';
const eventId='33333333-3333-4333-8333-333333333333';
test('device endpoints stay off without explicit private-test configuration',async t=>{
  delete process.env.DEVICE_INGEST_ENABLED;
  mockFetch(t);
  const caregiver=response(); await pair(request({action:'create',personId}),caregiver);
  assert.equal(caregiver.code,503);
  const device=response(); await deviceEvent(request({eventId,type:'risky_site_warning'},{authorization:'Bearer '+('a'.repeat(43))}),device);
  assert.equal(device.code,503);
});
test('device events reject unrecognized types, extra fields, and absent credentials',async()=>{
  for(const body of [{eventId,type:'made_up'},{eventId,type:'risky_site_warning',url:'https://private.example'}, {eventId:'bad',type:'risky_site_warning'}]) {
    const res=response(); await deviceEvent(request(body),res); assert.equal(res.code,400);
  }
  const res=response(); await deviceEvent(request({eventId,type:'risky_site_warning'},{authorization:''}),res);
  assert.equal(res.code,401);
});
test('pairing, recording, safe retry, and revocation bind events to an owned person',async t=>{
  process.env.DEVICE_INGEST_ENABLED='true'; process.env.SUPABASE_SECRET_KEY='test-secret';
  const writes=[];
  let stateRevoked=false, inserted=false;
  t.mock.method(globalThis,'fetch',async(url,init={})=>{
    const path=String(url),method=init.method || 'GET';
    if(path.includes('/auth/v1/user')) return new Response(JSON.stringify({id:'test-user',email:'caregiver@example.test'}),{status:200,headers:{'Content-Type':'application/json'}});
    if(path.includes('/protected_people')) return new Response(JSON.stringify({id:personId}),{status:200,headers:{'Content-Type':'application/json'}});
    if(path.includes('/device_installations') && method==='POST') {
      const body=JSON.parse(init.body); writes.push({kind:'pair',body});
      return new Response(JSON.stringify({id:installationId}),{status:201,headers:{'Content-Type':'application/json'}});
    }
    if(path.includes('/device_installations') && method==='PATCH') { stateRevoked=true; return new Response(JSON.stringify({id:installationId}),{status:200,headers:{'Content-Type':'application/json'}}); }
    if(path.includes('/device_installations')) return new Response(JSON.stringify({id:installationId,user_id:'test-user',person_id:personId,revoked_at:stateRevoked?new Date().toISOString():null}),{status:200,headers:{'Content-Type':'application/json'}});
    if(path.includes('/activity')) {
      const body=JSON.parse(init.body); writes.push({kind:'event',body});
      if(inserted) return new Response(JSON.stringify({code:'23505',message:'duplicate'}),{status:409,headers:{'Content-Type':'application/json'}});
      inserted=true; return new Response(null,{status:201});
    }
    throw new Error('Unexpected request: '+path);
  });
  try {
    const created=response(); await pair(request({action:'create',personId}),created);
    assert.equal(created.code,201);
    assert.equal(writes[0].body.token_hash,tokenHash(created.body.deviceToken));
    assert.ok(!JSON.stringify(writes).includes(created.body.deviceToken));
    const deviceRequest=request({eventId,type:'risky_site_warning'},{authorization:'Bearer '+created.body.deviceToken});
    const recorded=response(); await deviceEvent(deviceRequest,recorded);
    assert.equal(recorded.code,201);
    assert.equal(writes[1].body.person_id,personId);
    assert.equal(writes[1].body.user_id,'test-user');
    assert.equal(writes[1].body.device_event_id,eventId);
    assert.ok(!JSON.stringify(writes[1]).includes('private.example'));
    const retry=response(); await deviceEvent(deviceRequest,retry);
    assert.equal(retry.code,200); assert.deepEqual(retry.body,{recorded:true,duplicate:true});
    const revoked=response(); await pair(request({action:'revoke',installationId}),revoked);
    assert.equal(revoked.code,200); assert.deepEqual(revoked.body,{revoked:true});
    const afterRevoke=response(); await deviceEvent(deviceRequest,afterRevoke);
    assert.equal(afterRevoke.code,401);
  } finally { delete process.env.DEVICE_INGEST_ENABLED; delete process.env.SUPABASE_SECRET_KEY; }
});
