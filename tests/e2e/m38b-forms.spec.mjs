import {test,expect} from '@playwright/test';
import {management,bind,deploy} from './m27-node-auth0.mjs';
import {email,password} from './rbac/client.mjs';
import {authorization,complete} from './social/browser.mjs';
test.skip(!process.env.E2E_M38B,'Run make e2e-forms');
test.use({proxy:{server:'http://127.0.0.1:9198'}});
const user=async m=>(await m.users.list({q:`email:"${email}"`,search_engine:'v3'})).data[0];
async function login(page){const f=authorization({connection:'Username-Password-Authentication'});await page.goto(f.url);await page.fill('#username',email);await page.fill('#password',password);await page.click('button[type=submit]');return f;}

test('api.prompt.render shows a progressive-profiling form whose flow updates user_metadata, then login completes',async({page})=>{
 const m=await management();
 const action=await deploy(m,'Progressive profiling',`exports.onExecutePostLogin=(e,a)=>{if(!e.user.user_metadata.full_name)a.prompt.render('ap_profile',{vars:{plan:'gold'}});};
exports.onContinuePostLogin=(e,a)=>{a.idToken.setCustomClaim('https://forms.test/full_name',e.prompt.fields.full_name);a.idToken.setCustomClaim('https://forms.test/form',e.prompt.id);};`);
 await bind(m,[action]);
 const f=await login(page);
 await page.waitForURL(/^https:\/\/sdk\.e2e\.test\/u\/forms\/ap_profile\?state=/);
 // The rich text is sanitized: formatting kept, no script ran.
 await expect(page.locator('.za-rich b')).toHaveText('yourself');expect(await page.evaluate(()=>window.injected)).toBeUndefined();
 // Server-side validation keeps the step.
 await page.getByRole('button',{name:'Continue',exact:true}).click();await expect(page.locator('body')).toContainText('This field is required');
 await page.fill('#full_name','Jane Forms');await page.getByRole('button',{name:'Continue',exact:true}).click();
 const result=await complete(page,f);
 expect(result.claims['https://forms.test/full_name']).toBe('Jane Forms');expect(result.claims['https://forms.test/form']).toBe('ap_profile');
 const u=await user(m);expect(u.user_metadata.full_name).toBe('Jane Forms');expect(u.user_metadata.plan).toBe('gold');
 // node-auth0 reads the form, the flow and its execution.
 expect((await m.forms.list()).data.some(x=>x.id==='ap_profile')).toBe(true);
 const executions=(await m.flows.executions.list('af_saveprofile')).data;expect(executions.length).toBeGreaterThan(0);
 const debug=await m.flows.executions.get('af_saveprofile',executions[0].id,{hydrate:['debug']});expect(debug.status).toBe('completed');expect(JSON.stringify(debug.debug)).not.toContain('m24-admin-secret');
 // The next login (silent SSO) skips the form.
 const again=authorization({connection:'Username-Password-Authentication'});await page.goto(again.url);const second=await complete(page,again);expect(second.claims['https://forms.test/full_name']).toBeUndefined();
 await bind(m,[]);
});
