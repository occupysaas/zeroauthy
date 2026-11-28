// Plan 38b: unmodified pinned Deploy CLI 9.1.0 exports forms, flows and
// Flows Vault connections from one zeroauthy tenant and imports them into
// another; references travel by name and vault setups never leave.
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {readFile,writeFile,mkdir,readdir} from 'node:fs/promises';
import {writeFileSync} from 'node:fs';
import https from 'node:https';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {load} from 'js-yaml';
const root=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'../..');
const work=process.env.E2E_M38B_WORK, format=process.env.E2E_M38B_FORMAT, targetMode=process.env.E2E_M38B_TARGET;
assert.ok(['yaml','directory'].includes(format));assert.ok(['fresh','existing'].includes(targetMode));
const bin=path.join(root,'tests/e2e/node_modules/.bin/a0deploy');
const version=spawnSync(bin,['--version'],{encoding:'utf8'});assert.equal(version.status,0);assert.equal(version.stdout.trim(),'9.1.0');
const base={AUTH0_INCLUDED_ONLY:['forms','flows','flowVaultConnections'],AUTH0_ALLOW_DELETE:false,AUTH0_EXPORT_IDENTIFIERS:false};
const source={...base,AUTH0_DOMAIN:'cli.e2e.test',AUTH0_CLIENT_ID:'forms-source-admin',AUTH0_CLIENT_SECRET:process.env.E2E_M38B_SOURCE_ADMIN_SECRET};
const target={...base,AUTH0_DOMAIN:'target.cli.e2e.test',AUTH0_CLIENT_ID:'forms-target-admin',AUTH0_CLIENT_SECRET:process.env.E2E_M38B_TARGET_ADMIN_SECRET};
for(const [name,config] of [['source',source],['target',target]])await writeFile(path.join(work,`${name}.json`),JSON.stringify(config),{mode:0o600});
let call=0;
function checked(args,label){const r=spawnSync(bin,args,{cwd:root,env:process.env,encoding:'utf8'});writeFileSync(path.join(work,`tool-${++call}.log`),`${r.stdout??''}${r.stderr??''}`,{mode:0o600});if(r.status!==0){writeFileSync(path.join(work,'failure.log'),`${r.stdout??''}${r.stderr??''}`,{mode:0o600});throw new Error(`${label} exited ${r.status}; protected failure.log has diagnostics`);}return r;}
function deploy(command,config,input){checked([command,'--config_file',path.join(work,`${config}.json`),'--proxy_url','http://127.0.0.1:8098',...(command==='export'?['--format',format,'--output_folder',input]:['--input_file',input])],`a0deploy ${command}`);}
function request(config,method,route,body,token){return new Promise((resolve,reject)=>{const req=https.request({hostname:'127.0.0.1',port:config===source?8443:8444,servername:config.AUTH0_DOMAIN,path:route,method,headers:{host:config.AUTH0_DOMAIN,'content-type':'application/json',...(token?{authorization:`Bearer ${token}`}:{})}},res=>{let data='';res.setEncoding('utf8');res.on('data',s=>data+=s);res.on('end',()=>{if(res.statusCode<200||res.statusCode>=300){writeFileSync(path.join(work,'api-failure.json'),data,{mode:0o600});reject(new Error(`${method} ${route} returned ${res.statusCode}; protected api-failure.json has diagnostics`));return;}resolve(data?JSON.parse(data):null);});});req.on('error',reject);if(body!==undefined)req.write(JSON.stringify(body));req.end();});}
const tokens=new Map();
async function api(config,method,route,body){if(!tokens.has(config)){const t=await request(config,'POST','/oauth/token',{grant_type:'client_credentials',client_id:config.AUTH0_CLIENT_ID,client_secret:config.AUTH0_CLIENT_SECRET,audience:`https://${config.AUTH0_DOMAIN}/api/v2/`});tokens.set(config,t.access_token);}return request(config,method,`/api/v2/${route}`,body,tokens.get(config));}
const dirs={forms:'forms',flows:'flows',flowVaultConnections:'flow-vault-connections'};
async function exported(input){if(format==='yaml'){const doc=load(await readFile(input,'utf8'));for(const resource of ['forms','flows'])doc[resource]=await Promise.all((doc[resource]??[]).map(async e=>e.body?{...e,...JSON.parse(await readFile(path.join(path.dirname(input),e.body),'utf8')),body:undefined}:e));doc.flowVaultConnections??=[];return doc;}const rows={};for(const [resource,dir] of Object.entries(dirs)){let files=[];try{files=await readdir(path.join(input,dir));}catch{files=[];}rows[resource]=await Promise.all(files.filter(f=>f.endsWith('.json')).map(async f=>JSON.parse(await readFile(path.join(input,dir,f),'utf8'))));}return rows;}
async function exportOf(config,name){const folder=path.join(work,name);await mkdir(folder,{recursive:true});deploy('export',config===source?'source':'target',folder);const input=format==='yaml'?path.join(folder,'tenant.yaml'):folder;const data=await exported(input);const all=JSON.stringify(data);for(const secret of [source.AUTH0_CLIENT_SECRET,target.AUTH0_CLIENT_SECRET,process.env.E2E_M38B_VAULT_TOKEN])assert.equal(all.includes(secret),false,'export exposed a secret');return {input,data};}
// Source: a vault connection, a flow using it, a form running the flow.
const conn=await api(source,'POST','flows/vault/connections',{name:'Billing API',app_id:'HTTP',setup:{type:'BEARER',token:process.env.E2E_M38B_VAULT_TOKEN}});
const flow=await api(source,'POST','flows',{name:'Save profile',actions:[{id:'store',type:'FLOW',action:'STORE_VARS',params:{vars:{n:'{{fields.full_name}}'}}},{id:'call',type:'HTTP',action:'SEND_REQUEST',params:{connection_id:conn.id,url:'https://billing.example.test/profile',method:'POST',payload:{n:'{{vars.n}}'}}},{id:'notify',type:'SLACK',action:'POST_MESSAGE',params:{connection_id:conn.id,text:'done'},allow_failure:true}]});
const nodes=[{id:'one',type:'STEP',config:{next_node:'run',components:[{id:'full_name',category:'FIELD',type:'TEXT',label:'Full name',required:true},{id:'next',category:'BLOCK',type:'NEXT_BUTTON',config:{text:'Continue'}}]}},{id:'run',type:'FLOW',config:{flow_id:flow.id,next_node:'$ending'}}];
await api(source,'POST','forms',{name:'Progressive profile',start:{next_node:'one'},nodes,ending:{resume_flow:true},languages:{primary:'en'}});
if(targetMode==='existing'){
 // Same-name resources on the target take the update path.
 const c=await api(target,'POST','flows/vault/connections',{name:'Billing API',app_id:'HTTP'});
 const f=await api(target,'POST','flows',{name:'Save profile',actions:[]});
 await api(target,'POST','forms',{name:'Progressive profile',nodes:[{id:'old',type:'STEP',config:{next_node:'$ending',components:[]}}],start:{next_node:'old'}});
 assert.ok(c.id&&f.id);
}
const src=await exportOf(source,'source-export');
assert.equal(src.data.forms[0].nodes[1].config.flow_id,'Save profile','export names the flow');
assert.equal(src.data.flows[0].actions[1].params.connection_id,'Billing API','export names the vault connection');
for(let n=0;n<2;n++)deploy('import','target',src.input);
const tForms=await api(target,'GET','forms'),tFlows=await api(target,'GET','flows'),tConns=await api(target,'GET','flows/vault/connections');
assert.equal(tForms.length,1);assert.equal(tFlows.length,1);assert.equal(tConns.length,1);
const tForm=await api(target,'GET',`forms/${tForms[0].id}`),tFlow=await api(target,'GET',`flows/${tFlows[0].id}`);
assert.equal(tForm.nodes[1].config.flow_id,tFlow.id,'form references the target flow');
assert.equal(tFlow.actions[1].params.connection_id,tConns[0].id,'flow references the target connection');
assert.equal(tFlow.actions[2].type,'SLACK','vendor actions round trip');
const dst=await exportOf(target,'target-export');
const norm=d=>JSON.stringify({forms:d.forms.map(f=>({name:f.name,nodes:f.nodes,start:f.start,ending:f.ending})),flows:d.flows.map(f=>({name:f.name,actions:f.actions})),conns:d.flowVaultConnections.map(c=>({name:c.name,app_id:c.app_id}))});
assert.equal(norm(dst.data),norm(src.data));
console.log(`Forms deploy ${targetMode}/${format}: pinned 9.1.0 export/import/reimport/export passed`);
