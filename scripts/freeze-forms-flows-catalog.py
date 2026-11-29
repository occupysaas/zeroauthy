import json,sys,hashlib
src,out=sys.argv[1],sys.argv[2]
raw=open(src,'rb').read(); d=json.loads(raw); S=d['components']['schemas']
def refs(x):
    if isinstance(x,dict):
        for k,v in x.items():
            if k=='$ref': yield v.split('/')[-1]
            else: yield from refs(v)
    elif isinstance(x,list):
        for v in x: yield from refs(v)
def rw(x):
    if isinstance(x,dict): return {k:(v.replace('#/components/schemas/','#/$defs/') if k=='$ref' else rw(v)) for k,v in x.items()}
    if isinstance(x,list): return [rw(v) for v in x]
    return x
ops={}
for p,o in d['paths'].items():
    if not (p.startswith('/forms') or p.startswith('/flows')): continue
    for m,op in o.items():
        if not isinstance(op,dict) or m not in ('get','post','patch','delete'): continue
        e={'method':m.upper(),'path':'/api/v2'+p,'scopes':[s for x in op.get('security',[]) for v in x.values() for s in v]}
        b=op.get('requestBody',{}).get('content',{}).get('application/json')
        if b: e['request']=b['schema']['$ref'].split('/')[-1]
        for c,r in op.get('responses',{}).items():
            j=r.get('content',{}).get('application/json')
            if j: e['response']=j['schema']['$ref'].split('/')[-1]; e['status']=int(c)
            elif c in('204',): e['status']=204
        e['params']={q['name']:rw(q['schema']) for q in op.get('parameters',[]) if q.get('in')=='query'}
        ops[op['operationId']]=e
roots={v for e in ops.values() for k,v in e.items() if k in('request','response')}|{r for e in ops.values() for q in e['params'].values() for r in refs(q)}
seen=set(); st=list(roots)
while st:
    n=st.pop()
    if n not in seen: seen.add(n); st.extend(refs(S[n]))
cat={'source':'https://auth0.com/docs/oas/management/v2/management-api-oas.json','read':'2026-11-28','sha256':hashlib.sha256(raw).hexdigest(),
     'operations':dict(sorted(ops.items())),'$defs':{k:rw(S[k]) for k in sorted(seen)}}
json.dump(cat,open(out,'w'),indent=1,sort_keys=False); open(out,'a').write('\n')
print(len(ops),'operations',len(seen),'schemas')
