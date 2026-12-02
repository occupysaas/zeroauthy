// Plan 39e: the GitHub Enterprise SAML recipe from docs/saml.md (seeded as
// client m39e-ghes by run-m37a-saml.sh) against a service provider set up
// the way GitHub Enterprise Server expects: ACS https://HOST/saml/consume,
// entity ID and audience https://HOST, persistent NameID. Run through
// make e2e-saml.
import {test,expect} from '@playwright/test';
import {once} from 'node:events';
import {readFile} from 'node:fs/promises';
import https from 'node:https';
import express from 'express';
import {rateLimit} from 'express-rate-limit';
import {SAML} from '@node-saml/node-saml';
const work=process.env.E2E_M37A_WORK;
test.skip(!work,'Run make e2e-saml');
test.use({trace:'off'});
const origin='https://localhost:9543',host='https://127.0.0.1:9653',acs=`${host}/saml/consume`;
const credentials=work?JSON.parse(await readFile(`${work}/private-credentials.json`,'utf8')):{};
const PERSISTENT='urn:oasis:names:tc:SAML:2.0:nameid-format:persistent';
let server,saml;
// attr returns an attribute of the first <tag> or <prefix:tag> element. It
// finds the opening tag, then reads only up to its '>', so the response XML is
// scanned linearly (no backtracking regex over the whole document).
function attr(xml,tag,name){
 const at=xml.search(new RegExp(`<(?:[A-Za-z0-9]+:)?${tag}[\\s>]`));
 if(at<0)return undefined;
 const open=xml.slice(at,xml.indexOf('>',at)+1);
 return open.match(new RegExp(`\\s${name}="([^"]*)"`))?.[1];
}

async function adminToken(){
 const r=await fetch(`${origin}/oauth/token`,{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({grant_type:'client_credentials',client_id:'m37a-admin',client_secret:credentials.admin,audience:`${origin}/api/v2/`})});
 const b=await r.json();expect(r.status,JSON.stringify(b)).toBe(200);return b.access_token;
}
test.beforeAll(async()=>{
 const metadata=await (await fetch(`${origin}/samlp/metadata/m39e-ghes`)).text();
 const cert=metadata.match(/<(?:ds:)?X509Certificate>([^<]+)</);
 if(!cert)throw new Error('no IdP metadata for m39e-ghes: '+metadata.slice(0,200));
 saml=new SAML({entryPoint:`${origin}/samlp/m39e-ghes`,issuer:host,audience:host,callbackUrl:acs,idpCert:cert[1].replace(/\s+/g,''),wantAssertionsSigned:true,wantAuthnResponseSigned:false,identifierFormat:PERSISTENT});
 const app=express();app.use(rateLimit({windowMs:60_000,limit:200,standardHeaders:true,legacyHeaders:false}));app.use(express.urlencoded({extended:false,limit:'256kb'}));
 app.get('/login',async(_req,res)=>res.redirect(await saml.getAuthorizeUrlAsync('',undefined,{})));
 app.post('/saml/consume',async(req,res)=>{
  try{
   const {profile}=await saml.validatePostResponseAsync(req.body);
   const xml=Buffer.from(req.body.SAMLResponse,'base64').toString('utf8');
   res.json({nameID:profile.nameID,nameIDFormat:profile.nameIDFormat,username:profile.username,full_name:profile.full_name,emails:profile.emails,
    signature:attr(xml,'SignatureMethod','Algorithm'),digest:attr(xml,'DigestMethod','Algorithm'),
    destination:attr(xml,'Response','Destination'),recipient:attr(xml,'SubjectConfirmationData','Recipient'),
    audience:xml.slice(xml.indexOf('Audience>')+9,xml.indexOf('</',xml.indexOf('Audience>')))});
  }catch(e){res.status(400).json({error:String(e.message)})}
 });
 server=https.createServer({key:await readFile(`${work}/key.pem`),cert:await readFile(`${work}/cert.pem`)},app).listen(9653,'127.0.0.1');
 await once(server,'listening');
});
test.afterAll(async()=>{if(server){server.closeAllConnections();await new Promise(r=>server.close(r));}});

test('GitHub Enterprise Server-shaped SP signs in through the documented add-on',async({page})=>{
 const lookup=await fetch(`${origin}/api/v2/users-by-email?email=alice%40example.test`,{headers:{authorization:`Bearer ${await adminToken()}`}});
 const [alice]=await lookup.json();expect(lookup.status).toBe(200);
 expect(alice.user_id).toContain('|');expect(alice.nickname).toBeTruthy();
 await page.goto(`${host}/login`);
 await page.waitForURL(/\/u\/login/);await page.fill('#username','alice@example.test');await page.fill('#password',credentials.password);await page.click('button[type=submit]');
 await page.waitForURL(acs);
 const got=JSON.parse(await page.locator('body').innerText());
 expect(got.error).toBeUndefined();expect(got.username).toBeTruthy();
 expect(got).toMatchObject({nameIDFormat:PERSISTENT,nameID:alice.user_id,username:alice.nickname,full_name:'Fixture Alice',emails:'alice@example.test',
  signature:'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256',digest:'http://www.w3.org/2001/04/xmlenc#sha256',destination:acs,recipient:acs,audience:host});
});
