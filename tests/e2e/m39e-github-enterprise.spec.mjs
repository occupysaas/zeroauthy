// Plan 39e: the GitHub Enterprise oauth2 recipes from
// docs/social-connections.md, loaded verbatim and run against the local
// GitHub Enterprise-shaped upstream (/ghes for Server, /ghecom and
// /ghecom-api for GHE.com). Run through make e2e-github.
import {test,expect} from '@playwright/test';
import {Agent} from 'undici';
import {authorization,complete} from './social/browser.mjs';
import {api,upstream} from './social/client.mjs';
import {docRecipe} from './social/recipe.mjs';
if(process.env.E2E_M39C!=='1')throw new Error('Run make e2e-github; the GitHub Enterprise lane never silently skips');
test.use({proxy:{server:'http://127.0.0.1:9198'}});
test.describe.configure({mode:'serial'});

const providerFailed='We could not sign you in with that provider.';
const GUIDE='../../docs/social-connections.md';
const recipes=[
 {id:'ghes-oauth2',name:'ghes',web:'https://idp.e2e.test/ghes',hosts:{'https://ghe.example.com':'https://idp.e2e.test/ghes'}},
 {id:'ghecom-oauth2',name:'ghecom',web:'https://idp.e2e.test/ghecom',hosts:{'https://api.example.ghe.com':'https://idp.e2e.test/ghecom-api','https://example.ghe.com':'https://idp.e2e.test/ghecom'}},
];
const user=id=>api('users/'+encodeURIComponent(id));
async function account(id,login,email,mode='verified'){
 const r=await fetch('http://127.0.0.1:9173/github/account',{dispatcher:new Agent(),method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({ID:id,Login:login,Email:email,Mode:mode})});
 expect(r.status).toBe(204);
}
async function signIn(page,r,id){
 await page.context().clearCookies();
 const flow=authorization({connection:r.name});
 await page.goto(flow.url);
 await expect(page).toHaveTitle('Mock GitHub sign-in');
 const up=new URL(page.url());
 expect(up.origin+up.pathname).toBe(r.web+'/login/oauth/authorize');
 expect(up.searchParams.get('scope')).toBe('read:user user:email');
 await page.fill('#subject',id);
 const callback=page.waitForResponse(res=>{const u=new URL(res.url());return u.hostname==='sdk.e2e.test'&&u.pathname==='/login/callback';});
 await page.getByRole('button',{name:'Allow',exact:true}).click();
 return {flow,callback:await callback};
}

for(const r of recipes){
 test.describe(r.id,()=>{
  test('the recipe creates a connection',async()=>{
   const body=await docRecipe(GUIDE,r.id,r.hosts);
   expect(body.strategy).toBe('oauth2');
   const created=await api('connections','POST',{...body,name:r.name,enabled_clients:['m24-spa'],options:{...body.options,client_id:upstream.id,client_secret:upstream.secret}});
   expect(created.status,JSON.stringify(created.body)).toBe(201);
  });
  test('verified account: user, email and nickname; a rename keeps the user',async({page})=>{
   const sub=`oauth2|${r.name}|123456789012`;
   await account('123456789012','octo','octo@ghe.e2e.test');
   let {flow}=await signIn(page,r,'123456789012');
   expect((await complete(page,flow)).claims.sub).toBe(sub);
   const first=await user(sub);
   expect(first.status).toBe(200);
   expect(first.body).toMatchObject({user_id:sub,email:'octo@ghe.e2e.test',email_verified:true,nickname:'octo'});
   await account('123456789012','octo','octo@ghe.e2e.test','rename');
   ({flow}=await signIn(page,r,'123456789012'));
   expect((await complete(page,flow)).claims.sub).toBe(sub);
   const again=await user(sub);
   expect(again.body).toMatchObject({user_id:sub,nickname:'octo-renamed',created_at:first.body.created_at});
  });
  test('no verified email: signs in without an email',async({page})=>{
   const sub=`oauth2|${r.name}|223456789012`;
   await account('223456789012','nomail','nomail@ghe.e2e.test','unverified');
   const {flow}=await signIn(page,r,'223456789012');
   expect((await complete(page,flow)).claims.sub).toBe(sub);
   const u=await user(sub);
   expect(u.status).toBe(200);
   expect(u.body.email).toBeUndefined();
  });
  test('a refused /user/emails ends the login with the generic error',async({page})=>{
   await account('323456789012','denied','denied@ghe.e2e.test','no-scope-403');
   const {callback}=await signIn(page,r,'323456789012');
   expect(callback.status()).toBeGreaterThanOrEqual(400);
   await expect(page.locator('body')).toContainText(providerFailed);
   const text=await page.locator('body').innerText();
   expect(text).not.toContain('Resource not accessible');expect(text).not.toContain('idp.e2e.test');
   expect((await user(`oauth2|${r.name}|323456789012`)).status).toBe(404);
  });
 });
}
