// Plan 38c: tenant network ACLs over real requests (first cell only) and
// the unmodified pinned Deploy CLI 9.1.0 round trip of networkACLs between
// two zeroauthy tenants.
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {readFile,writeFile,mkdir,readdir} from 'node:fs/promises';
import {writeFileSync} from 'node:fs';
import https from 'node:https';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {load} from 'js-yaml';
const root=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'../..');
const work=process.env.E2E_M38C_WORK, format=process.env.E2E_M38C_FORMAT, targetMode=process.env.E2E_M38C_TARGET;
assert.ok(['yaml','directory'].includes(format));assert.ok(['fresh','existing'].includes(targetMode));
const bin=path.join(root,'tests/e2e/node_modules/.bin/a0deploy');
const version=spawnSync(bin,['--version'],{encoding:'utf8'});assert.equal(version.status,0);assert.equal(version.stdout.trim(),'9.1.0');
const base={AUTH0_INCLUDED_ONLY:['networkACLs'],AUTH0_ALLOW_DELETE:false,AUTH0_EXPORT_IDENTIFIERS:false};
const source={...base,AUTH0_DOMAIN:'cli.e2e.test',AUTH0_CLIENT_ID:'acls-source-admin',AUTH0_CLIENT_SECRET:process.env.E2E_M38C_SOURCE_ADMIN_SECRET};
const target={...base,AUTH0_DOMAIN:'target.cli.e2e.test',AUTH0_CLIENT_ID:'acls-target-admin',AUTH0_CLIENT_SECRET:process.env.E2E_M38C_TARGET_ADMIN_SECRET};
for(const [name,config] of [['source',source],['target',target]])await writeFile(path.join(work,`${name}.json`),JSON.stringify(config),{mode:0o600});
let call=0;
function checked(args,label){const r=spawnSync(bin,args,{cwd:root,env:process.env,encoding:'utf8'});writeFileSync(path.join(work,`tool-${++call}.log`),`${r.stdout??''}${r.stderr??''}`,{mode:0o600});if(r.status!==0){writeFileSync(path.join(work,'failure.log'),`${r.stdout??''}${r.stderr??''}`,{mode:0o600});throw new Error(`${label} exited ${r.status}; protected failure.log has diagnostics`);}return r;}
function deploy(command,config,input){checked([command,'--config_file',path.join(work,`${config}.json`),'--proxy_url','http://127.0.0.1:8098',...(command==='export'?['--format',format,'--output_folder',input]:['--input_file',input])],`a0deploy ${command}`);}
// raw sends one request and returns {status, headers, body} whatever the status.
function raw(config,method,route,{body,token,headers={}}={}){return new Promise((resolve,reject)=>{const req=https.request({hostname:'127.0.0.1',port:config===source?8443:8444,servername:config.AUTH0_DOMAIN,path:route,method,headers:{host:config.AUTH0_DOMAIN,'content-type':'application/json',...(token?{authorization:`Bearer ${token}`}:{}),...headers}},res=>{let data='';res.setEncoding('utf8');res.on('data',s=>data+=s);res.on('end',()=>resolve({status:res.statusCode,headers:res.headers,body:data}));});req.on('error',reject);if(body!==undefined)req.write(JSON.stringify(body));req.end();});}
async function request(config,method,route,body,token){const r=await raw(config,method,route,{body,token});if(r.status<200||r.status>=300){writeFileSync(path.join(work,'api-failure.json'),r.body,{mode:0o600});throw new Error(`${method} ${route} returned ${r.status}; protected api-failure.json has diagnostics`);}return r.body?JSON.parse(r.body):null;}
const tokens=new Map();
async function token(config){if(!tokens.has(config)){const t=await request(config,'POST','/oauth/token',{grant_type:'client_credentials',client_id:config.AUTH0_CLIENT_ID,client_secret:config.AUTH0_CLIENT_SECRET,audience:`https://${config.AUTH0_DOMAIN}/api/v2/`});tokens.set(config,t.access_token);}return tokens.get(config);}
async function api(config,method,route,body){return request(config,method,`/api/v2/${route}`,body,await token(config));}

if(targetMode==='fresh'&&format==='yaml'){
 // Enforcement over real requests from 127.0.0.1 (no proxy headers trusted).
 const ua=agent=>({'user-agent':agent});
 const made=[];
 for(const body of [
  {description:'monitor everything',active:true,priority:1,rule:{action:{log:true},scope:'tenant',match_all:true}},
  {description:'trusted agent',active:true,priority:2,rule:{action:{allow:true},scope:'authentication',match:{user_agents:['e2e-allowed/1']}}},
  {description:'blocked agents',active:true,priority:3,rule:{action:{block:true},scope:'authentication',match:{user_agents:['e2e-blocked/1','e2e-allowed/1']}}},
  {description:'loopback probe',active:true,priority:4,rule:{action:{block:true},scope:'tenant',match:{ipv4_cidrs:['127.0.0.0/8'],user_agents:['e2e-ip/1']}}},
  {description:'maintenance',active:true,priority:5,rule:{action:{redirect:true,redirect_uri:'https://status.example.test/maintenance'},scope:'authentication',match:{user_agents:['e2e-redirect/1']}}},
 ])made.push(await api(source,'POST','network-acls',body));
 const authorize='/authorize?client_id=none&response_type=code';
 let r=await raw(source,'GET',authorize,{headers:ua('e2e-blocked/1')});
 assert.equal(r.status,403,'blocked user agent');assert.equal(JSON.parse(r.body).error,'access_denied');
 r=await raw(source,'GET',authorize,{headers:{...ua('e2e-blocked/1'),accept:'text/html'}});
 assert.equal(r.status,403);assert.match(r.headers['content-type'],/^text\/html/);assert.equal(r.body.includes('client_id'),false,'the page echoes nothing');
 r=await raw(source,'GET',authorize,{headers:ua('e2e-allowed/1')});
 assert.notEqual(r.status,403,'an allow at priority 2 wins over the block at 3');
 r=await raw(source,'GET',authorize,{headers:ua('e2e-ip/1')});
 assert.equal(r.status,403,'the loopback client IP matched');
 r=await raw(source,'GET',authorize,{headers:ua('e2e-redirect/1')});
 assert.equal(r.status,302);assert.equal(r.headers.location,'https://status.example.test/maintenance');
 r=await raw(source,'GET','/healthz',{headers:ua('e2e-ip/1')});
 assert.equal(r.status,200,'health checks are exempt');
 // The Management API (scope management) is untouched by these rules.
 const listed=await api(source,'GET','network-acls');
 assert.deepEqual(listed.map(a=>a.priority),[1,2,3,4,5]);
 r=await raw(source,'POST','/api/v2/network-acls',{token:await token(source),body:{description:'dup',active:true,priority:3,rule:{action:{log:true},scope:'tenant',match_all:true}}});
 assert.equal(r.status,409,'priorities are unique');
 r=await raw(source,'POST','/api/v2/network-acls',{token:await token(source),body:{description:'geo',active:false,priority:9,rule:{action:{block:true},scope:'tenant',match:{geo_country_codes:['FR']}}}});
 assert.equal(r.status,201);assert.match(r.headers.warning,/geo_country_codes/,'never-matching signals are flagged');
 made.push(JSON.parse(r.body));
 for(const a of made)await api(source,'DELETE',`network-acls/${a.id}`);
 r=await raw(source,'GET',authorize,{headers:ua('e2e-blocked/1')});
 assert.notEqual(r.status,403,'deletes apply at once');
 console.log('Network ACL enforcement: block (JSON and page), allow before block, client IP, redirect, health exemption, unique priority and warnings passed');
}

// Deploy CLI round trip.
const acls=[
 {description:'office',active:true,priority:10,rule:{action:{allow:true},scope:'management',match:{ipv4_cidrs:['198.51.100.0/24'],ipv6_cidrs:['2001:db8::/32']}}},
 {description:'watch bots',active:true,priority:20,rule:{action:{log:true},scope:'authentication',match:{user_agents:['bot/1']},not_match:{hostnames:['login.example.test']}}},
 {description:'maintenance',active:false,priority:30,rule:{action:{redirect:true,redirect_uri:'https://status.example.test/'},scope:'tenant',match_all:true}},
];
for(const a of acls)await api(source,'POST','network-acls',a);
if(targetMode==='existing'){
 // Same-priority ACLs on the target take the update path.
 await api(target,'POST','network-acls',{description:'old office',active:false,priority:10,rule:{action:{block:true},scope:'tenant',match_all:true}});
}
const dir='network-acls';
async function exported(input){if(format==='yaml'){const doc=load(await readFile(input,'utf8'));return doc.networkACLs??[];}let files=[];try{files=await readdir(path.join(input,dir));}catch{files=[];}return Promise.all(files.filter(f=>f.endsWith('.json')).map(async f=>JSON.parse(await readFile(path.join(input,dir,f),'utf8'))));}
async function exportOf(config,name){const folder=path.join(work,name);await mkdir(folder,{recursive:true});deploy('export',config===source?'source':'target',folder);const input=format==='yaml'?path.join(folder,'tenant.yaml'):folder;const data=await exported(input);const all=JSON.stringify(data);for(const secret of [source.AUTH0_CLIENT_SECRET,target.AUTH0_CLIENT_SECRET])assert.equal(all.includes(secret),false,'export exposed a secret');return {input,data};}
const src=await exportOf(source,'source-export');
assert.equal(src.data.length,3,'three ACLs exported');
for(let n=0;n<2;n++)deploy('import','target',src.input);
const tAcls=await api(target,'GET','network-acls');
assert.equal(tAcls.length,3,'no duplicates after two imports');
const dst=await exportOf(target,'target-export');
const canon=v=>Array.isArray(v)?v.map(canon):v&&typeof v==='object'?Object.fromEntries(Object.keys(v).sort().map(k=>[k,canon(v[k])])):v;
const norm=list=>JSON.stringify(canon([...list].sort((a,b)=>a.priority-b.priority).map(a=>({description:a.description,active:a.active,priority:a.priority,rule:a.rule}))));
assert.equal(norm(dst.data),norm(src.data));
assert.equal(norm(tAcls),norm(acls));
console.log(`Network ACL deploy ${targetMode}/${format}: pinned 9.1.0 export/import/reimport/export passed`);
