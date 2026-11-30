import {test,expect} from '@playwright/test';
import {readFile} from 'node:fs/promises';
import {Agent} from 'undici';
import {management,bind,deploy} from './m27-node-auth0.mjs';
import {api,replicaDispatcher,fixtureFetch,primary} from './social/client.mjs';
import {audience,email,password,grant,decode} from './rbac/client.mjs';

test.skip(!process.env.E2E_M38E,'Run make e2e-stripe');
test.use({proxy:{server:'http://127.0.0.1:9198'}});
// Import the shipped console template, rather than maintaining a second copy.
const {actionTemplates}=await import('../../console/src/pages/actions/templates.ts');
const code=actionTemplates.find(t=>t.id==='stripe-customer').code;
const CLAIM='https://example.com/stripe_customer_id';
const secret='sk_test_fixture_stripe_38e';
const direct=new Agent();
async function fake(path='',method='GET') {
 const r=await fetch('http://127.0.0.1:9186/control'+path,{method,dispatcher:direct});expect(r.ok).toBe(true);return r.json();
}
function privateValue(value) {
 const raw=typeof value==='string'?value:JSON.stringify(value);
 expect(raw).not.toContain(secret);
 expect(raw).not.toContain('fixture body must never be logged');
}
function claims(tokens,id) {
 for(const name of ['id_token','access_token']) {const payload=decode(tokens[name]);expect(payload[CLAIM]).toBe(id);privateValue(payload);privateValue(tokens[name]);}
}

test('Stripe customer: first, repeat, concurrent, failure, timeout and private logs',async({page})=>{
 test.setTimeout(120_000);
 expect(await readFile(new URL('../../docs/stripe-customers.md',import.meta.url),'utf8')).toContain(code);
 const m=await management();
 await m.resourceServers.create({name:'Stripe acceptance API',identifier:audience,skip_consent_for_verifiable_first_party_clients:true});
 const action=await deploy(m,'Stripe customer',code,'post-login',{secrets:[{name:'STRIPE_SECRET_KEY',value:secret},{name:'STRIPE_API_BASE',value:'http://127.0.0.1:9186'}]});
 await bind(m,[action]);
 const user=(await m.users.list({q:`email:"${email}"`,search_engine:'v3'})).data[0];
 const first=await grant();const id=decode(first.id_token)[CLAIM];expect(id).toMatch(/^cus_/);claims(first,id);
 expect((await m.users.get(user.user_id)).app_metadata.stripe_customer_id).toBe(id);
 let state=await fake();expect(state.requests).toHaveLength(1);expect(Object.keys(state.customers)).toHaveLength(1);
 expect(state.requests[0]).toEqual({key:`zeroauthy-customer-${user.user_id}`,email,name:'Stripe User',user_id:user.user_id,content_type:'application/x-www-form-urlencoded'});
 claims(await grant(),id);expect((await fake()).requests).toHaveLength(1);

 const concurrent=await m.users.create({connection:'Username-Password-Authentication',email:'stripe-concurrent@e2e.local',password,email_verified:true,name:'Concurrent Customer'});
 await fake('/race','POST');
 const second=async()=>{
  const r=await fixtureFetch(`https://${primary}/oauth/token`,{dispatcher:replicaDispatcher,method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({grant_type:'password',client_id:'m26-password',client_secret:'m26-password-secret-not-for-production',username:concurrent.email,password,audience,scope:'openid profile email'})});
  expect(r.ok).toBe(true);return r.json();
 };
 const both=await Promise.all([grant({username:concurrent.email}),second()]);
 const cid=decode(both[0].id_token)[CLAIM];expect(cid).toMatch(/^cus_/);both.forEach(t=>claims(t,cid));
 state=await fake();expect(Object.keys(state.customers)).toHaveLength(2);
 const requests=state.requests.filter(r=>r.user_id===concurrent.user_id);
 expect(requests).toHaveLength(2);
 expect(requests.every(r=>r.key===`zeroauthy-customer-${concurrent.user_id}`)).toBe(true);
 expect((await m.users.get(concurrent.user_id)).app_metadata.stripe_customer_id).toBe(cid);

 const failed=await m.users.create({connection:'Username-Password-Authentication',email:'stripe-failure@e2e.local',password,email_verified:true});
 await fake('/fail','POST');claims(await grant({username:failed.email}),undefined);
 expect((await m.users.get(failed.user_id)).app_metadata?.stripe_customer_id).toBeUndefined();
 const retried=await grant({username:failed.email});expect(decode(retried.id_token)[CLAIM]).toMatch(/^cus_/);
 const timed=await m.users.create({connection:'Username-Password-Authentication',email:'stripe-timeout@e2e.local',password,email_verified:true});
 await fake('/delay','POST');claims(await grant({username:timed.email}),undefined);
 expect((await m.users.get(timed.user_id)).app_metadata?.stripe_customer_id).toBeUndefined();

 // Read persisted operator execution responses, including the Action console.
 await page.goto(await readFile(process.env.E2E_SETUP_FILE,'utf8'));
 const operatorPassword='Plan38e-Operator-Password-2026';
 await page.fill('#password',operatorPassword);await page.fill('#password_confirm',operatorPassword);await page.click('button[type=submit]');await expect(page.locator('h1')).toHaveText('Password changed');
 await page.goto('https://system.e2e.test/admin/');await page.waitForURL(/\/u\/login/);
 await page.fill('#username','operator@e2e.local');await page.fill('#password',operatorPassword);await page.click('button[type=submit]');await page.waitForURL(/\/admin\/t\/.+/);
 const logs=await api('logs?per_page=100');expect(logs.status).toBe(200);privateValue(logs.body);
 const details=await Promise.all(logs.body.map(l=>api('logs/'+l.log_id)));
 details.forEach(d=>{expect(d.status).toBe(200);privateValue(d.body);});
 const listing=page.waitForResponse(r=>new URL(r.url()).pathname==='/api/system/tenants/rbac/actions/executions'&&r.request().method()==='GET');
 await page.goto('https://system.e2e.test/admin/t/rbac/actions-logs');
 const listed=await listing;expect(listed.ok()).toBe(true);const executions=await listed.json();privateValue(executions);
 const ids=executions.map(e=>e.id);expect(ids.length).toBeGreaterThanOrEqual(7);
 const consoles=[];
 for(const execution of ids) {
  const response=page.waitForResponse(r=>new URL(r.url()).pathname==='/api/system/tenants/rbac/actions/executions/'+execution&&r.request().method()==='GET');
  await page.goto(`https://system.e2e.test/admin/t/rbac/actions/executions/${execution}`);
  const r=await response;expect(r.ok()).toBe(true);const data=await r.json();privateValue(data);consoles.push(...data.results.flatMap(result=>result.logs||[]));
 }
 expect(consoles).toContain('stripe customer: HTTP 500');expect(consoles).toContain('stripe customer: HTTP 0');
 expect(consoles.every(line=>/^stripe customer: HTTP \d+$/.test(line))).toBe(true);
 privateValue(await readFile(process.env.E2E_STRIPE_SERVER_LOG,'utf8'));
 await bind(m,[]);
 const removed=await fetch('http://127.0.0.1:9186/v1/customers/'+encodeURIComponent(id),{method:'DELETE',dispatcher:direct});
 expect(removed.ok).toBe(true);expect(await removed.json()).toEqual({id,deleted:true});
 expect(Object.values((await fake()).customers)).not.toContain(id);
});

test('opt-in Stripe test-mode create and delete',async()=>{
 const key=process.env.E2E_STRIPE_TEST_KEY;
 test.skip(!key,'Set E2E_STRIPE_TEST_KEY to opt into Stripe test mode');
 if(!/^sk_test_/.test(key))throw Error('E2E_STRIPE_TEST_KEY must start with sk_test_; refusing non-test Stripe credentials');
 const m=await management();
 const action=await deploy(m,'Stripe live test-mode check',code,'post-login',{secrets:[{name:'STRIPE_SECRET_KEY',value:key}]});
 let customer;
 try {
  const result=await m.actions.test(action.id,{payload:{user:{user_id:`stripe-test-${Date.now()}`,email:'stripe-test@example.test',name:'Disposable zeroauthy acceptance customer',app_metadata:{}}}});
  const command=result.payload.commands.find(c=>c.op==='idToken.setCustomClaim');
  // Command representation is the runner's Auth0-compatible test API.
  customer=command?.args[1] ?? result.payload.commands.find(c=>c.op==='user.setAppMetadata')?.args[1];
  expect(customer).toMatch(/^cus_/);
 } finally {
  try {
   if(customer) {
    const r=await fetch('https://api.stripe.com/v1/customers/'+encodeURIComponent(customer),{method:'DELETE',dispatcher:direct,headers:{Authorization:'Bearer '+key}});
    expect(r.ok).toBe(true);
   }
  } finally {
   await m.actions.delete(action.id);
  }
 }
});
