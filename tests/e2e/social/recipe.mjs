// docRecipe loads a copyable recipe from a guide so E2E lanes run exactly
// what the documentation says (Plan 39e). The block is the first ```json
// fence after `<!-- recipe:<id> -->`. hosts maps each placeholder origin to
// a fixture origin; longer placeholders are replaced first so
// https://api.example.ghe.com is not caught by https://example.ghe.com.
import {readFile} from 'node:fs/promises';

export async function docRecipe(file, id, hosts) {
 const text = await readFile(file, 'utf8');
 const marker = `<!-- recipe:${id} -->`;
 const at = text.indexOf(marker);
 if (at < 0) throw new Error(`recipe:${id} not found in ${file}`);
 const fence = text.slice(at + marker.length).match(/```json\n([\s\S]*?)\n```/);
 if (!fence) throw new Error(`recipe:${id} has no json block in ${file}`);
 let body = fence[1];
 for (const from of Object.keys(hosts).sort((a, b) => b.length - a.length)) {
  if (!body.includes(from)) throw new Error(`placeholder ${from} not found in recipe:${id}`);
  body = body.split(from).join(hosts[from]);
 }
 const left = body.match(/[a-z0-9.-]*(?:example\.com|ghe\.com)/i);
 if (left) throw new Error(`unsubstituted host ${left[0]} in recipe:${id}`);
 return JSON.parse(body);
}
