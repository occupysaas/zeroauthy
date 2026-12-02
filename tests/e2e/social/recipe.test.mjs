// node --test tests/e2e/social/recipe.test.mjs: the guide recipe loader.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join,relative} from 'node:path';
import {docRecipe} from './recipe.mjs';

const doc=['# Guide','','<!-- recipe:sample -->','','```json','{"url":"https://ghe.example.com/api/v3/user","api":"https://api.example.ghe.com/user","web":"https://example.ghe.com/login"}','```',''].join('\n');
async function guide(text=doc){
 const dir=await mkdtemp(join(tmpdir(),'recipe-'));
 const file=join(dir,'guide.md');await writeFile(file,text);
 return relative(process.cwd(),file);
}
const hosts={'https://ghe.example.com':'https://idp.e2e.test/ghes','https://api.example.ghe.com':'https://idp.e2e.test/ghecom-api','https://example.ghe.com':'https://idp.e2e.test/ghecom'};

test('parses the block after the marker and substitutes hosts, longest first',async()=>{
 assert.deepEqual(await docRecipe(await guide(),'sample',hosts),{url:'https://idp.e2e.test/ghes/api/v3/user',api:'https://idp.e2e.test/ghecom-api/user',web:'https://idp.e2e.test/ghecom/login'});
});
test('a missing marker throws',async()=>{
 await assert.rejects(docRecipe(await guide(),'missing',hosts),/recipe:missing not found/);
});
test('a placeholder that does not occur throws',async()=>{
 await assert.rejects(docRecipe(await guide(),'sample',{...hosts,'https://other.example.com':'https://x.e2e.test'}),/placeholder .* not found/);
});
test('a host left unsubstituted throws',async()=>{
 await assert.rejects(docRecipe(await guide(),'sample',{'https://ghe.example.com':'https://idp.e2e.test/ghes'}),/unsubstituted host/);
});
