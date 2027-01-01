import assert from 'node:assert/strict';
import worker from './worker.js';
const certs=new Map(), audits=[];
function matches(row,sql,args){
 let i=0;
 if(sql.includes('(id LIKE')){const q=args[i].slice(1,-1).replace(/\\(.)/g,'$1').toLowerCase();i+=4;if(![row.id,row.name,row.course,row.issuer].some(x=>x.toLowerCase().includes(q)))return false}
 if(sql.includes('issuer = ?')){const v=args[i++];if(sql.includes('COLLATE NOCASE')?row.issuer.toLowerCase()!==String(v).toLowerCase():row.issuer!==v)return false}
 if(sql.includes("status = 'revoked'")&&row.status!=='revoked')return false;
 const today=new Date().toISOString().slice(0,10);
 if(sql.includes("expires < date('now')")&&!(row.status==='valid'&&row.expires&&row.expires<today))return false;
 if(sql.includes("expires >= date('now')")&&!(row.status==='valid'&&(!row.expires||row.expires>=today)))return false;
 if(sql.includes("issued <= date('now')")&&!(row.issued<=today))return false;
 if(sql.includes("issued > date('now')")&&!(row.issued>today))return false;
 return true;
}
const DB={
 // D1 batch() is transactional: if any statement fails, none are applied.
 async batch(statements){
  const certSnapshot=new Map([...certs].map(([k,v])=>[k,{...v}])),auditSnapshot=audits.length;
  try{const out=[];for(const s of statements)out.push(await s.run());return out}
  catch(e){certs.clear();for(const[k,v]of certSnapshot)certs.set(k,v);audits.length=auditSnapshot;throw e}
 },
 prepare(sql){const make=(args)=>({
 async run(){
  if(sql.startsWith('INSERT INTO certificates')){const[id,name,course,issuer,grade,course_code,recipient_email,issued,expires,metadata,token]=args;if(name==='FAIL-MID-BATCH')throw new Error('simulated D1 failure');if([...certs.values()].some(r=>r.id.toUpperCase()===String(id).toUpperCase()))throw new Error('UNIQUE constraint failed: certificates.id');certs.set(id,{id,name,course,issuer,grade,course_code,recipient_email,issued,expires,metadata,token,status:'valid',created_at:new Date().toISOString(),revoked_at:null,revoked_reason:''});return{meta:{changes:1}}}
  if(sql.startsWith('INSERT INTO audit_logs')){audits.push({id:audits.length+1,action:args[0],certificate_id:args[1],detail:args[2],created_at:new Date().toISOString()});return{meta:{changes:1}}}
  if(sql.startsWith('UPDATE certificates')){const row=certs.get(args[1]);if(!row||row.status!=='valid')return{meta:{changes:0}};row.status='revoked';row.revoked_reason=args[0];row.revoked_at=new Date().toISOString();return{meta:{changes:1}}}
  throw new Error('Unexpected run SQL '+sql);
 },
 async first(){
  if(sql.includes('COUNT(*)')){const rows=[...certs.values()],today=new Date().toISOString().slice(0,10);return{total:rows.length,valid:rows.filter(r=>r.status==='valid'&&r.issued<=today&&(!r.expires||r.expires>=today)).length,not_yet_valid:rows.filter(r=>r.status==='valid'&&r.issued>today).length,revoked:rows.filter(r=>r.status==='revoked').length,expired:rows.filter(r=>r.status==='valid'&&r.expires&&r.expires<today).length,issuers:new Set(rows.map(r=>r.issuer)).size,courses:new Set(rows.map(r=>r.course)).size}}
  if(sql.includes('UPPER(id)'))return[...certs.values()].find(r=>r.id.toUpperCase()===String(args[0]).trim().toUpperCase())||null;return certs.get(args[0])||null;
 },
 async all(){
  if(sql.includes('FROM audit_logs')){let rows=[...audits].reverse(),i=0;if(sql.includes('UPPER(certificate_id)')){const v=args[i++];rows=rows.filter(r=>String(r.certificate_id||'').toUpperCase()===String(v).toUpperCase())}else if(sql.includes('certificate_id = ?')){const v=args[i++];rows=rows.filter(r=>r.certificate_id===v)}if(sql.includes('action = ?')){const v=args[i++];rows=rows.filter(r=>r.action===v)}return{results:rows.slice(args[i+1],args[i+1]+args[i])}}
  const limit=args.at(-2),offset=args.at(-1);return{results:[...certs.values()].filter(r=>matches(r,sql,args)).slice(offset,offset+limit)};
 }
});return{bind:(...args)=>make(args),...make([])}}};
const env={DB,SIGNING_SECRET:'test-signing-secret',ISSUER_API_KEY:'test-issuer-key',RATE_LIMIT_PER_MINUTE:'1000'};
const call=(path,opts={})=>worker.fetch(new Request('https://api.example'+path,opts),env);
const auth={'Authorization':'Bearer test-issuer-key','Content-Type':'application/json'};
let r=await call('/health');assert.equal(r.status,200);assert.ok(r.headers.get('x-ratelimit-limit'));
r=await call('/api/certificates',{method:'POST',headers:{'Content-Type':'application/json'},body:'{}'});assert.equal(r.status,401);
r=await call('/api/certificates',{method:'POST',headers:auth,body:JSON.stringify({name:'Bad Date',course:'X',issuer:'Y',issued:'2026-02-30'})});assert.equal(r.status,400);
r=await call('/api/certificates',{method:'POST',headers:auth,body:JSON.stringify({name:'Test Student',course:'Web Development',issuer:'Test Institute',grade:'A',issued:'2026-01-01',expires:'2027-01-01',courseCode:'WEB-101',metadata:{cohort:'2026'}})});
assert.equal(r.status,201);const issued=await r.json();assert.equal(issued.certificate.expires,'2027-01-01');assert.equal(issued.certificate.kid,'v1');assert.equal(issued.verificationPath,'/api/certificates/'+issued.certificate.id);const compact=JSON.parse(Buffer.from(issued.token.split('.')[0],'base64url'));assert.equal(compact.n,'Test Student');assert.equal(compact.name,undefined);
r=await call('/api/verify?token='+encodeURIComponent(issued.token));let out=await r.json();assert.equal(out.valid,true);
const[body,sig]=issued.token.split('.'),payload=JSON.parse(Buffer.from(body,'base64url'));payload.n='Changed';
r=await call('/api/verify?token='+encodeURIComponent(Buffer.from(JSON.stringify(payload)).toString('base64url')+'.'+sig));out=await r.json();assert.equal(out.valid,false);
r=await call('/api/certificates/'+issued.certificate.id);out=await r.json();assert.equal(out.found,true);assert.equal(out.certificate.metadata,undefined);
r=await call('/api/certificates/bulk',{method:'POST',headers:auth,body:JSON.stringify({certificates:[{name:'Bulk One',course:'Security',issuer:'Test Institute'},{name:'Bulk Two',course:'Security',issuer:'Test Institute',issued:'2020-01-01',expires:'2020-12-31'}]})});
assert.equal(r.status,201);const bulk=await r.json();assert.equal(bulk.count,2);
r=await call('/api/verify?token='+encodeURIComponent(bulk.certificates[1].token));out=await r.json();assert.equal(out.status,'expired');
r=await call('/api/certificates?q=Bulk&status=expired',{headers:auth});out=await r.json();assert.equal(out.count,1);
r=await call('/api/stats',{headers:auth});out=await r.json();assert.deepEqual(out.stats,{total:3,valid:2,notYetValid:0,revoked:0,expired:1,issuers:1,courses:2});
r=await call(`/api/certificates/${issued.certificate.id}/revoke`,{method:'POST',headers:auth,body:JSON.stringify({reason:'Issued in error'})});assert.equal(r.status,200);
r=await call('/api/verify?token='+encodeURIComponent(issued.token));out=await r.json();assert.equal(out.status,'revoked');
r=await call('/api/audit?action=revoked',{headers:auth});out=await r.json();assert.equal(out.count,1);assert.equal(out.events[0].detail,'Issued in error');
r=await call('/api/certificates/bulk',{method:'POST',headers:auth,body:JSON.stringify({certificates:[{name:'Good',course:'X',issuer:'Y'},{name:'',course:'X',issuer:'Y'}]})});assert.equal(r.status,400);assert.equal(certs.size,3);
const limitedEnv={...env,RATE_LIMIT_PER_MINUTE:'1'};
let lr=await worker.fetch(new Request('https://api.example/health',{headers:{'CF-Connecting-IP':'203.0.113.9'}}),limitedEnv);assert.equal(lr.status,200);
lr=await worker.fetch(new Request('https://api.example/health',{headers:{'CF-Connecting-IP':'203.0.113.9'}}),limitedEnv);assert.equal(lr.status,429);assert.ok(lr.headers.get('retry-after'));
console.log('All CertVerify backend tests passed.');

// Key rotation: old v1 certificates still verify after v2 becomes active.
const rotatedEnv={...env,SIGNING_KEYS:JSON.stringify({v1:'test-signing-secret',v2:'rotated-secret'}),ACTIVE_KID:'v2'};
let rr=await worker.fetch(new Request('https://api.example/api/verify?token='+encodeURIComponent(bulk.certificates[0].token)),rotatedEnv);
let rout=await rr.json();assert.equal(rout.valid,true);
rr=await worker.fetch(new Request('https://api.example/api/certificates',{method:'POST',headers:auth,body:JSON.stringify({name:'Rotated',course:'Security',issuer:'Test Institute'})}),rotatedEnv);
assert.equal(rr.status,201);const rotated=await rr.json();assert.equal(rotated.certificate.kid,'v2');
rr=await worker.fetch(new Request('https://api.example/api/verify?token='+encodeURIComponent(rotated.token)),rotatedEnv);
rout=await rr.json();assert.equal(rout.valid,true);
const unknownPayload={v:3,kid:'v9',i:rotated.certificate.id,n:'Rotated',c:'Security',u:'Test Institute',d:'2026-01-01'};
const unknownBody=Buffer.from(JSON.stringify(unknownPayload)).toString('base64url');
rr=await worker.fetch(new Request('https://api.example/api/verify?token='+encodeURIComponent(unknownBody+'.invalid')),rotatedEnv);
rout=await rr.json();assert.equal(rout.status,'unknown_key');assert.match(rout.reason,/Unknown signing key ID "v9"/);
// Legacy long-key token without kid verifies with SIGNING_SECRET as v1.
const legacyPayload={v:2,id:bulk.certificates[0].certificate.id,name:'Bulk One',course:'Security',issuer:'Test Institute',issued:bulk.certificates[0].certificate.issued};
const legacyBody=Buffer.from(JSON.stringify(legacyPayload)).toString('base64url');
const {createHmac}=await import('node:crypto');
const legacyToken=legacyBody+'.'+createHmac('sha256','test-signing-secret').update(legacyBody).digest('base64url');
rr=await worker.fetch(new Request('https://api.example/api/verify?token='+encodeURIComponent(legacyToken)),rotatedEnv);
rout=await rr.json();assert.equal(rout.valid,true);
console.log('Key rotation and compact token tests passed.');

// Cycle 2: future-issued certificate is not valid yet, lookup agrees.
rr=await worker.fetch(new Request('https://api.example/api/certificates',{method:'POST',headers:auth,body:JSON.stringify({name:'Future',course:'X',issuer:'Y',issued:'2099-01-01'})}),rotatedEnv);
assert.equal(rr.status,201);const futureCert=await rr.json();
rr=await worker.fetch(new Request('https://api.example/api/verify?token='+encodeURIComponent(futureCert.token)),rotatedEnv);
rout=await rr.json();assert.equal(rout.valid,false);assert.equal(rout.status,'not_yet_valid');
rr=await worker.fetch(new Request('https://api.example/api/certificates/'+futureCert.certificate.id),rotatedEnv);
rout=await rr.json();assert.equal(rout.valid,false);assert.equal(rout.status,'not_yet_valid');
console.log('Cycle 2 backend regression tests passed.');

// Cycle 6 regressions: grade/course-code record match, case-insensitive ID,
// not-yet-valid stats/filter, LIKE escaping, body size, control characters.
const futurePayload=JSON.parse(Buffer.from(futureCert.token.split('.')[0],'base64url'));futurePayload.g='A+';
const mismatchBody=Buffer.from(JSON.stringify(futurePayload)).toString('base64url');
rr=await worker.fetch(new Request('https://api.example/api/verify?token='+encodeURIComponent(mismatchBody+'.'+createHmac('sha256','rotated-secret').update(mismatchBody).digest('base64url'))),rotatedEnv);
rout=await rr.json();assert.equal(rout.valid,false);assert.equal(rout.status,'invalid');
rr=await worker.fetch(new Request('https://api.example/api/certificates/'+futureCert.certificate.id.toLowerCase()),rotatedEnv);
rout=await rr.json();assert.equal(rr.status,200);assert.equal(rout.found,true);assert.equal(rout.certificate.id,futureCert.certificate.id);
rr=await worker.fetch(new Request('https://api.example/api/stats',{headers:auth}),rotatedEnv);
rout=await rr.json();assert.equal(rout.stats.notYetValid,1);assert.equal(rout.stats.valid,2);
rr=await worker.fetch(new Request('https://api.example/api/certificates?status=not_yet_valid',{headers:auth}),rotatedEnv);
rout=await rr.json();assert.equal(rout.count,1);assert.equal(rout.certificates[0].status,'not_yet_valid');
rr=await worker.fetch(new Request('https://api.example/api/certificates?status=valid',{headers:auth}),rotatedEnv);
rout=await rr.json();assert.ok(rout.certificates.every(c=>c.status==='valid'));
rr=await worker.fetch(new Request('https://api.example/api/certificates?q='+encodeURIComponent('%'),{headers:auth}),rotatedEnv);
rout=await rr.json();assert.equal(rout.count,0);
rr=await worker.fetch(new Request('https://api.example/api/certificates',{method:'POST',headers:auth,body:JSON.stringify({name:'Case Test',course:'X',issuer:'Y'})}),rotatedEnv);
assert.equal(rr.status,201);const caseCert=await rr.json();
rr=await worker.fetch(new Request(`https://api.example/api/certificates/${caseCert.certificate.id.toLowerCase()}/revoke`,{method:'POST',headers:auth,body:JSON.stringify({reason:'case'})}),rotatedEnv);
rout=await rr.json();assert.equal(rr.status,200);assert.equal(rout.id,caseCert.certificate.id);
rr=await worker.fetch(new Request('https://api.example/api/audit?action=revoked&certificateId='+caseCert.certificate.id,{headers:auth}),rotatedEnv);
rout=await rr.json();assert.equal(rout.count,1);
rr=await worker.fetch(new Request('https://api.example/api/certificates',{method:'POST',headers:auth,body:JSON.stringify({name:'A'.repeat(300000),course:'X',issuer:'Y'})}),rotatedEnv);
assert.equal(rr.status,413);
rr=await worker.fetch(new Request('https://api.example/api/certificates',{method:'POST',headers:auth,body:JSON.stringify({name:'Ali\nID: FAKE',course:'X',issuer:'Y'})}),rotatedEnv);
assert.equal(rr.status,400);
rr=await worker.fetch(new Request('https://api.example/api/certificates',{method:'POST',headers:auth,body:'{not json'}),rotatedEnv);
assert.equal(rr.status,400);
console.log('Cycle 6 backend regression tests passed.');

// Cycle 12 regressions: non-string dates, honest issue status, public
// revocation privacy, revoke body limit, fractional paging, audit ID cap.
const sizeBefore12=certs.size;
rr=await worker.fetch(new Request('https://api.example/api/certificates',{method:'POST',headers:auth,body:JSON.stringify({name:'Numeric Expiry',course:'X',issuer:'Y',expires:20271231})}),rotatedEnv);
assert.equal(rr.status,400);assert.equal(certs.size,sizeBefore12);
rr=await worker.fetch(new Request('https://api.example/api/certificates',{method:'POST',headers:auth,body:JSON.stringify({name:'Numeric Issued',course:'X',issuer:'Y',issued:123})}),rotatedEnv);
assert.equal(rr.status,400);assert.equal(certs.size,sizeBefore12);
rr=await worker.fetch(new Request('https://api.example/api/certificates',{method:'POST',headers:auth,body:JSON.stringify({name:'Already Expired',course:'X',issuer:'Y',issued:'2020-01-01',expires:'2020-12-31'})}),rotatedEnv);
assert.equal(rr.status,201);rout=await rr.json();assert.equal(rout.certificate.status,'expired');
rr=await worker.fetch(new Request('https://api.example/api/certificates',{method:'POST',headers:auth,body:JSON.stringify({name:'Future Status',course:'X',issuer:'Y',issued:'2099-01-01'})}),rotatedEnv);
assert.equal(rr.status,201);rout=await rr.json();assert.equal(rout.certificate.status,'not_yet_valid');
rr=await worker.fetch(new Request('https://api.example/api/certificates/'+issued.certificate.id),rotatedEnv);
rout=await rr.json();assert.equal(rout.status,'revoked');
assert.equal('revokedReason' in rout.certificate,false);assert.equal('revokedAt' in rout.certificate,false);
rr=await worker.fetch(new Request('https://api.example/api/verify?token='+encodeURIComponent(issued.token)),rotatedEnv);
rout=await rr.json();assert.equal(rout.status,'revoked');assert.equal('revokedReason' in rout.certificate,false);
rr=await worker.fetch(new Request('https://api.example/api/certificates?status=revoked&limit=100',{headers:auth}),rotatedEnv);
rout=await rr.json();assert.ok(rout.certificates.some(c=>c.id===issued.certificate.id&&c.revokedReason==='Issued in error'));
rr=await worker.fetch(new Request('https://api.example/api/certificates',{method:'POST',headers:auth,body:JSON.stringify({name:'Revoke Limit',course:'X',issuer:'Y'})}),rotatedEnv);
assert.equal(rr.status,201);const revokeTarget=await rr.json();
rr=await worker.fetch(new Request(`https://api.example/api/certificates/${revokeTarget.certificate.id}/revoke`,{method:'POST',headers:auth,body:JSON.stringify({reason:'x'.repeat(300000)})}),rotatedEnv);
assert.equal(rr.status,413);
rr=await worker.fetch(new Request(`https://api.example/api/certificates/${revokeTarget.certificate.id}/revoke`,{method:'POST',headers:auth}),rotatedEnv);
assert.equal(rr.status,200);
rr=await worker.fetch(new Request('https://api.example/api/certificates?limit=2.5&offset=1.5',{headers:auth}),rotatedEnv);
assert.equal(rr.status,200);rout=await rr.json();assert.equal(rout.limit,2);assert.equal(rout.offset,1);assert.equal(rout.count,2);
rr=await worker.fetch(new Request('https://api.example/api/audit?limit=2.9&offset=0.5',{headers:auth}),rotatedEnv);
assert.equal(rr.status,200);rout=await rr.json();assert.equal(rout.limit,2);assert.equal(rout.offset,0);
const hugeId='X'.repeat(5000);
const hugeBody=Buffer.from(JSON.stringify({v:3,kid:'v9',i:hugeId,n:'A',c:'X',u:'Y',d:'2026-01-01'})).toString('base64url');
rr=await worker.fetch(new Request('https://api.example/api/verify?token='+encodeURIComponent(hugeBody+'.invalid')),rotatedEnv);
rout=await rr.json();assert.equal(rout.status,'unknown_key');
assert.ok(audits.every(a=>!a.certificate_id||a.certificate_id.length<=64));
rr=await worker.fetch(new Request('https://api.example/health'),rotatedEnv);
rout=await rr.json();assert.equal(rout.version,'1.4.0');
console.log('Cycle 12 backend regression tests passed.');

// Cycle 17 regressions: custom certificate IDs in API mode, atomic bulk
// issuing, malformed percent-encoding, case-insensitive audit/issuer
// filters, and an upper bound on verification token length.
const sizeBefore17=certs.size;
rr=await worker.fetch(new Request('https://api.example/api/certificates',{method:'POST',headers:auth,body:JSON.stringify({id:'INST-2027-001',name:'Custom Id',course:'X',issuer:'Y'})}),rotatedEnv);
assert.equal(rr.status,201);const customCert=await rr.json();assert.equal(customCert.certificate.id,'INST-2027-001');
rr=await worker.fetch(new Request('https://api.example/api/certificates/inst-2027-001'),rotatedEnv);
rout=await rr.json();assert.equal(rr.status,200);assert.equal(rout.certificate.id,'INST-2027-001');
rr=await worker.fetch(new Request('https://api.example/api/verify?token='+encodeURIComponent(customCert.token)),rotatedEnv);
rout=await rr.json();assert.equal(rout.valid,true);
rr=await worker.fetch(new Request('https://api.example/api/certificates',{method:'POST',headers:auth,body:JSON.stringify({id:'inst-2027-001',name:'Dupe',course:'X',issuer:'Y'})}),rotatedEnv);
assert.equal(rr.status,409);assert.equal(certs.size,sizeBefore17+1);
rr=await worker.fetch(new Request('https://api.example/api/certificates',{method:'POST',headers:auth,body:JSON.stringify({id:'../../etc',name:'Bad Id',course:'X',issuer:'Y'})}),rotatedEnv);
assert.equal(rr.status,400);assert.equal(certs.size,sizeBefore17+1);
rr=await worker.fetch(new Request('https://api.example/api/certificates/bulk',{method:'POST',headers:auth,body:JSON.stringify({certificates:[{id:'BULK-A',name:'One',course:'X',issuer:'Y'},{id:'bulk-a',name:'Two',course:'X',issuer:'Y'}]})}),rotatedEnv);
assert.equal(rr.status,400);rout=await rr.json();assert.ok(rout.errors.some(e=>e.index===1));assert.equal(certs.size,sizeBefore17+1);
rr=await worker.fetch(new Request('https://api.example/api/certificates/bulk',{method:'POST',headers:auth,body:JSON.stringify({certificates:[{id:'BULK-NEW',name:'One',course:'X',issuer:'Y'},{id:'INST-2027-001',name:'Two',course:'X',issuer:'Y'}]})}),rotatedEnv);
assert.equal(rr.status,409);rout=await rr.json();assert.ok(rout.errors.some(e=>e.index===1));assert.equal(certs.size,sizeBefore17+1);
rr=await worker.fetch(new Request('https://api.example/api/certificates/bulk',{method:'POST',headers:auth,body:JSON.stringify({certificates:[{id:'BULK-OK-1',name:'One',course:'X',issuer:'Y'},{id:'BULK-OK-2',name:'FAIL-MID-BATCH',course:'X',issuer:'Y'}]})}),rotatedEnv);
assert.equal(rr.status,500);assert.equal(certs.size,sizeBefore17+1);
rr=await worker.fetch(new Request('https://api.example/api/certificates/bulk',{method:'POST',headers:auth,body:JSON.stringify({certificates:[{id:'BULK-OK-1',name:'One',course:'X',issuer:'Y'},{id:'BULK-OK-2',name:'Two',course:'X',issuer:'Y'}]})}),rotatedEnv);
assert.equal(rr.status,201);rout=await rr.json();assert.equal(rout.count,2);assert.equal(rout.certificates[0].certificate.id,'BULK-OK-1');
rr=await worker.fetch(new Request('https://api.example/api/certificates/%E0%A4%A'),rotatedEnv);
assert.equal(rr.status,400);
rr=await worker.fetch(new Request('https://api.example/api/certificates/%E0%A4%A/revoke',{method:'POST',headers:auth,body:'{}'}),rotatedEnv);
assert.equal(rr.status,400);
rr=await worker.fetch(new Request('https://api.example/api/audit?certificateId=inst-2027-001',{headers:auth}),rotatedEnv);
rout=await rr.json();assert.ok(rout.count>=1);
rr=await worker.fetch(new Request('https://api.example/api/certificates?issuer='+encodeURIComponent('test institute'),{headers:auth}),rotatedEnv);
rout=await rr.json();assert.ok(rout.count>=1);
rr=await worker.fetch(new Request('https://api.example/api/verify?token='+'a'.repeat(8193)+'.b'),rotatedEnv);
rout=await rr.json();assert.equal(rout.valid,false);assert.equal(rout.status,'invalid');assert.match(rout.reason,/too long/i);
rr=await worker.fetch(new Request('https://api.example/health'),rotatedEnv);
rout=await rr.json();assert.equal(rout.version,'1.4.0');assert.ok(rout.features.includes('atomic-bulk'));assert.ok(rout.features.includes('custom-certificate-id'));
console.log('Cycle 17 backend regression tests passed.');
