// CertVerify API: Cloudflare Worker + D1.
// Secrets: ISSUER_API_KEY plus SIGNING_KEYS JSON (kid -> secret) and/or
// legacy SIGNING_SECRET (treated as kid v1). ACTIVE_KID selects signing key.
// Binding: DB. Optional vars: ALLOWED_ORIGIN, RATE_LIMIT_PER_MINUTE.
const enc=new TextEncoder(), VERSION='1.4.0', buckets=new Map();
const b64url=b=>{let s='';for(const x of new Uint8Array(b))s+=String.fromCharCode(x);return btoa(s).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'')};
const decode=s=>{const b=s.replace(/-/g,'+').replace(/_/g,'/');const bin=atob(b+'='.repeat((4-b.length%4)%4));return new TextDecoder().decode(Uint8Array.from(bin,c=>c.charCodeAt(0)))};
async function hmac(secret,msg){const k=await crypto.subtle.importKey('raw',enc.encode(secret),{name:'HMAC',hash:'SHA-256'},false,['sign']);return b64url(await crypto.subtle.sign('HMAC',k,enc.encode(msg)))}
async function digest(s){return new Uint8Array(await crypto.subtle.digest('SHA-256',enc.encode(s)))}
async function same(a,b){if(!a||!b)return false;const[x,y]=await Promise.all([digest(a),digest(b)]);let d=0;for(let i=0;i<x.length;i++)d|=x[i]^y[i];return d===0}
function headers(env,extra={}){return{'Content-Type':'application/json','Access-Control-Allow-Origin':env.ALLOWED_ORIGIN||'https://solohackerzorg.github.io','Access-Control-Allow-Methods':'GET, POST, OPTIONS','Access-Control-Allow-Headers':'Content-Type, Authorization','Access-Control-Expose-Headers':'X-Request-Id, X-RateLimit-Limit, X-RateLimit-Remaining, X-RateLimit-Reset, Retry-After','X-Content-Type-Options':'nosniff','Cache-Control':'no-store',...extra}}
function json(env,status,body,extra){return new Response(JSON.stringify(body),{status,headers:headers(env,extra)})}
async function issuer(req,env){const a=req.headers.get('Authorization')||'';return same(a.startsWith('Bearer ')?a.slice(7):'',env.ISSUER_API_KEY)}
function rate(req,env,scope){
 const limit=Math.max(1,Math.min(10000,Number(env.RATE_LIMIT_PER_MINUTE)||120)),now=Date.now(),windowStart=Math.floor(now/60000)*60000;
 const ip=req.headers.get('CF-Connecting-IP')||req.headers.get('X-Forwarded-For')||'local',key=`${scope}:${ip}:${windowStart}`;
 const count=(buckets.get(key)||0)+1;buckets.set(key,count);
 if(buckets.size>5000){for(const k of buckets.keys())if(!k.endsWith(String(windowStart)))buckets.delete(k)}
 return{allowed:count<=limit,headers:{'X-RateLimit-Limit':String(limit),'X-RateLimit-Remaining':String(Math.max(0,limit-count)),'X-RateLimit-Reset':String(Math.ceil((windowStart+60000)/1000)),...(count>limit?{'Retry-After':String(Math.max(1,Math.ceil((windowStart+60000-now)/1000)))}:{})}};
}
async function body(req,env,extra){
 const len=Number(req.headers.get('Content-Length')||0);if(len>262144)throw json(env,413,{error:'Request body is too large.'},extra);
 const text=await req.text();if(text.length>262144)throw json(env,413,{error:'Request body is too large.'},extra);
 try{return JSON.parse(text)}catch{throw json(env,400,{error:'Send valid JSON.'},extra)}
}
const isDate=s=>{if(!/^\d{4}-\d{2}-\d{2}$/.test(s||''))return false;const d=new Date(s+'T00:00:00Z');return !isNaN(d)&&d.toISOString().slice(0,10)===s};
function validate(data){
 if(!data||typeof data!=='object'||Array.isArray(data))return{error:'Certificate data must be an object.'};
 const fields={name:120,course:160,issuer:120,grade:40,courseCode:40,recipientEmail:160};
 const out={};
 for(const[k,max]of Object.entries(fields)){const v=data[k]??'';if(typeof v!=='string')return{error:`${k} must be text.`};out[k]=v.trim();if(/[\u0000-\u001f\u007f\u202a-\u202e\u2066-\u2069]/.test(out[k]))return{error:`${k} must not contain control or text-direction override characters.`};if(out[k].length>max)return{error:`${k} is too long.`}}
 if(!out.name||!out.course||!out.issuer)return{error:'name, course and issuer are required.'};
 if(out.recipientEmail&&!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(out.recipientEmail))return{error:'recipientEmail is not valid.'};
 if(data.id!==undefined&&data.id!==null&&typeof data.id!=='string')return{error:'id must be text.'};
 out.id=typeof data.id==='string'?data.id.trim():'';
 if(out.id&&!/^[A-Za-z0-9][A-Za-z0-9-]{0,63}$/.test(out.id))return{error:'id must be 1-64 letters, numbers or hyphens, starting with a letter or number.'};
 if(data.issued!==undefined&&data.issued!==null&&typeof data.issued!=='string')return{error:'issued must be text.'};
 if(data.expires!==undefined&&data.expires!==null&&typeof data.expires!=='string')return{error:'expires must be text.'};
 out.issued=typeof data.issued==='string'&&data.issued.trim()?data.issued.trim():new Date().toISOString().slice(0,10);
 out.expires=typeof data.expires==='string'?data.expires.trim():'';
 if(!isDate(out.issued))return{error:'issued must be a real YYYY-MM-DD date.'};
 if(out.expires&&(!isDate(out.expires)||out.expires<out.issued))return{error:'expires must be a real date on or after issued.'};
 let metadata={};
 if(data.metadata!==undefined){if(!data.metadata||typeof data.metadata!=='object'||Array.isArray(data.metadata))return{error:'metadata must be an object.'};if(JSON.stringify(data.metadata).length>2000)return{error:'metadata is too large.'};metadata=data.metadata}
 return{value:{...out,metadata}};
}

function signingKeys(env){
 const keys={};
 if(env.SIGNING_SECRET)keys.v1=env.SIGNING_SECRET;
 if(env.SIGNING_KEYS){
  let parsed;try{parsed=typeof env.SIGNING_KEYS==='string'?JSON.parse(env.SIGNING_KEYS):env.SIGNING_KEYS}catch{throw new Error('SIGNING_KEYS must be a JSON object mapping key IDs to secrets.')}
  if(!parsed||typeof parsed!=='object'||Array.isArray(parsed))throw new Error('SIGNING_KEYS must be a JSON object mapping key IDs to secrets.');
  for(const[kid,secret]of Object.entries(parsed)){
   if(!/^[A-Za-z0-9._-]{1,32}$/.test(kid)||typeof secret!=='string'||!secret)throw new Error('SIGNING_KEYS contains an invalid key ID or empty secret.');
   keys[kid]=secret;
  }
 }
 return keys;
}
function activeKid(env,keys){
 const kid=String(env.ACTIVE_KID||'v1').trim();
 if(!keys[kid])throw new Error(`ACTIVE_KID "${kid}" is not present in SIGNING_KEYS or SIGNING_SECRET.`);
 return kid;
}
function compactPayload(p){
 const out={v:3,kid:p.kid,i:p.id,n:p.name,c:p.course,u:p.issuer,d:p.issued};
 if(p.grade)out.g=p.grade;if(p.courseCode)out.cc=p.courseCode;if(p.expires)out.x=p.expires;
 return out;
}
function normalizePayload(p){
 if(!p||typeof p!=='object')return null;
 if(p.i!==undefined||p.n!==undefined)return{v:p.v||3,kid:p.kid||'v1',id:p.i||'',name:p.n||'',course:p.c||'',issuer:p.u||'',grade:p.g||'',courseCode:p.cc||'',issued:p.d||'',expires:p.x||''};
 return{...p,kid:p.kid||'v1',grade:p.grade||'',courseCode:p.courseCode||'',expires:p.expires||''};
}
async function audit(env,action,certId,detail=''){try{await env.DB.prepare('INSERT INTO audit_logs (action, certificate_id, detail) VALUES (?, ?, ?)').bind(action,certId?String(certId).slice(0,64):null,String(detail).slice(0,500)).run()}catch{/* audit must not break core flow if migration pending */}}
function publicCert(row,includeMetadata=false){if(!row)return null;let metadata={};try{metadata=JSON.parse(row.metadata||'{}')}catch{}const today=new Date().toISOString().slice(0,10),expired=!!row.expires&&row.expires<today,notYet=row.issued>today;return{id:row.id,name:row.name,course:row.course,issuer:row.issuer,grade:row.grade||'',courseCode:row.course_code||'',issued:row.issued,expires:row.expires||'',status:row.status==='valid'&&notYet?'not_yet_valid':expired&&row.status==='valid'?'expired':row.status,...(includeMetadata?{metadata,revokedAt:row.revoked_at||null,revokedReason:row.revoked_reason||''}:{}),createdAt:row.created_at||null}}
async function prepareCertificate(env,input){
 const keys=signingKeys(env),kid=activeKid(env,keys);
 const p={v:3,kid,id:input.id||'CV-'+crypto.randomUUID().replace(/-/g,'').slice(0,16).toUpperCase(),name:input.name,course:input.course,issuer:input.issuer,issued:input.issued,expires:input.expires,grade:input.grade,courseCode:input.courseCode};
 const encoded=b64url(enc.encode(JSON.stringify(compactPayload(p)))),token=encoded+'.'+await hmac(keys[kid],encoded);
 const statement=env.DB.prepare(`INSERT INTO certificates (id,name,course,issuer,grade,course_code,recipient_email,issued,expires,metadata,token,status) VALUES (?,?,?,?,?,?,?,?,?,?,?,'valid')`)
 .bind(p.id,p.name,p.course,p.issuer,p.grade,p.courseCode,input.recipientEmail,p.issued,p.expires||null,JSON.stringify(input.metadata),token);
 const today=new Date().toISOString().slice(0,10),status=p.issued>today?'not_yet_valid':p.expires&&p.expires<today?'expired':'valid';
 return{statement,kid,result:{certificate:{...p,metadata:input.metadata,status},token,verificationPath:`/api/certificates/${encodeURIComponent(p.id)}`,tokenVerificationPath:`/api/verify?token=${encodeURIComponent(token)}`}};
}
async function existingId(env,id){
 const row=await env.DB.prepare('SELECT id FROM certificates WHERE UPPER(id) = UPPER(?)').bind(id).first();
 return row?row.id:null;
}
const isUniqueError=e=>/unique|constraint/i.test(String(e&&e.message||e));
async function issue(req,env,extra){
 const data=await body(req,env,extra),v=validate(data);if(v.error)return json(env,400,{error:v.error},extra);
 if(v.value.id&&await existingId(env,v.value.id))return json(env,409,{error:'Certificate ID already exists.',id:v.value.id},extra);
 const prepared=await prepareCertificate(env,v.value);
 try{await prepared.statement.run()}catch(e){if(isUniqueError(e))return json(env,409,{error:'Certificate ID already exists.',id:prepared.result.certificate.id},extra);throw e}
 await audit(env,'issued',prepared.result.certificate.id,`${prepared.result.certificate.issuer} kid=${prepared.kid}`);
 return json(env,201,prepared.result,extra);
}
async function bulk(req,env,extra){
 const data=await body(req,env,extra),items=Array.isArray(data)?data:data.certificates;
 if(!Array.isArray(items)||!items.length||items.length>100)return json(env,400,{error:'Send certificates array with 1 to 100 items.'},extra);
 const checked=items.map((x,i)=>({i,...validate(x)}));const bad=checked.filter(x=>x.error);
 if(bad.length)return json(env,400,{error:'No certificates were issued because some rows are invalid.',errors:bad.map(x=>({index:x.i,error:x.error}))},extra);
 const seen=new Map(),duplicates=[];
 for(const x of checked){if(!x.value.id)continue;const key=x.value.id.toUpperCase();if(seen.has(key))duplicates.push({index:x.i,error:`Duplicate certificate ID "${x.value.id}" in this batch (first used at index ${seen.get(key)}).`});else seen.set(key,x.i)}
 if(duplicates.length)return json(env,400,{error:'No certificates were issued because some certificate IDs are duplicated in the batch.',errors:duplicates},extra);
 const conflicts=[];
 for(const x of checked){if(x.value.id&&await existingId(env,x.value.id))conflicts.push({index:x.i,error:`Certificate ID "${x.value.id}" already exists.`})}
 if(conflicts.length)return json(env,409,{error:'No certificates were issued because some certificate IDs already exist.',errors:conflicts},extra);
 const prepared=[];for(const x of checked)prepared.push(await prepareCertificate(env,x.value));
 // One D1 batch is transactional: either every certificate lands or none do,
 // so a mid-batch failure never leaves a partial class issued.
 try{
  if(typeof env.DB.batch==='function')await env.DB.batch(prepared.map(x=>x.statement));
  else for(const x of prepared)await x.statement.run();
 }catch(e){if(isUniqueError(e))return json(env,409,{error:'No certificates were issued because a certificate ID already exists.'},extra);throw e}
 for(const x of prepared)await audit(env,'issued',x.result.certificate.id,`${x.result.certificate.issuer} kid=${x.kid}`);
 await audit(env,'bulk_issued',null,`${prepared.length} certificates`);
 return json(env,201,{count:prepared.length,certificates:prepared.map(x=>x.result)},extra);
}
async function verify(req,env,url,extra){
 let token=url.searchParams.get('token')||'';
 if(!token&&req.method==='POST'){const d=await body(req,env,extra);token=d.token||''}
 const text=String(token).trim();
 if(text.length>8192)return json(env,400,{valid:false,status:'invalid',reason:'Token is too long.'},extra);
 const parts=text.split('.');
 if(parts.length!==2||!parts[0]||!parts[1])return json(env,400,{valid:false,status:'invalid',reason:'Token format is not correct.'},extra);
 let payload;try{payload=normalizePayload(JSON.parse(decode(parts[0])))}catch{return json(env,200,{valid:false,status:'invalid',reason:'Token could not be read.'},extra)}
 if(!payload||!payload.id)return json(env,200,{valid:false,status:'invalid',reason:'Token payload is missing a certificate ID.'},extra);
 const kid=payload.kid||'v1',key=signingKeys(env)[kid];
 if(!key){await audit(env,'verification_failed',payload.id,`unknown_kid:${kid}`);return json(env,200,{valid:false,status:'unknown_key',kid,reason:`Unknown signing key ID "${kid}". The issuer may have retired this key.`},extra)}
 const expected=await hmac(key,parts[0]);
 if(!await same(parts[1],expected)){await audit(env,'verification_failed',payload.id,'signature');return json(env,200,{valid:false,status:'invalid',kid,reason:'Signature does not match. Details may have been changed.'},extra)}
 const row=await env.DB.prepare('SELECT * FROM certificates WHERE id = ?').bind(payload.id).first();
 if(!row){await audit(env,'verification_failed',payload.id,'not_found');return json(env,200,{valid:false,status:'not_found',reason:'Certificate ID is not in the issuer record.'},extra)}
 if(payload.name!==row.name||payload.course!==row.course||payload.issuer!==row.issuer||payload.issued!==row.issued||(payload.expires||'')!==(row.expires||'')||(payload.grade||'')!==(row.grade||'')||(payload.courseCode||'')!==(row.course_code||'')){await audit(env,'verification_failed',payload.id,'payload_mismatch');return json(env,200,{valid:false,status:'invalid',reason:'Token details do not match the issuer record.'},extra)}
 const cert=publicCert(row);
 if(cert.status!=='valid'){await audit(env,'verification_failed',payload.id,cert.status);return json(env,200,{valid:false,status:cert.status,reason:cert.status==='expired'?'This certificate has expired.':cert.status==='not_yet_valid'?'This certificate is not valid yet. Its issue date is in the future.':'This certificate has been revoked.',certificate:cert},extra)}
 await audit(env,'verified',payload.id,'token');
 return json(env,200,{valid:true,status:'valid',certificate:cert},extra);
}
async function lookup(env,id,extra){
 const row=await env.DB.prepare('SELECT * FROM certificates WHERE UPPER(id) = UPPER(?)').bind(String(id).trim()).first();
 if(!row)return json(env,404,{found:false,error:'Certificate not found.'},extra);
 const cert=publicCert(row);return json(env,200,{found:true,valid:cert.status==='valid',status:cert.status,certificate:cert},extra);
}
function page(url){const limit=Math.floor(Math.max(1,Math.min(100,Number(url.searchParams.get('limit'))||25))),offset=Math.floor(Math.max(0,Number(url.searchParams.get('offset'))||0));return{limit,offset}}
async function list(env,url,extra){
 const{limit,offset}=page(url),q=(url.searchParams.get('q')||'').trim().slice(0,120),status=url.searchParams.get('status')||'',issuerName=(url.searchParams.get('issuer')||'').trim().slice(0,120);
 if(status&&!['valid','revoked','expired','not_yet_valid'].includes(status))return json(env,400,{error:'status must be valid, revoked, expired or not_yet_valid.'},extra);
 const where=[],args=[];
 if(q){where.push("(id LIKE ? ESCAPE '\\' OR name LIKE ? ESCAPE '\\' OR course LIKE ? ESCAPE '\\' OR issuer LIKE ? ESCAPE '\\')");args.push(...Array(4).fill(`%${q.replace(/[\\%_]/g,'\\$&')}%`))}
 if(issuerName){where.push('issuer = ? COLLATE NOCASE');args.push(issuerName)}
 if(status==='revoked'){where.push("status = 'revoked'")}
 if(status==='expired'){where.push("status = 'valid' AND expires IS NOT NULL AND expires < date('now')")}
 if(status==='valid'){where.push("status = 'valid' AND issued <= date('now') AND (expires IS NULL OR expires >= date('now'))")}
 if(status==='not_yet_valid'){where.push("status = 'valid' AND issued > date('now')")}
 const sql=`SELECT * FROM certificates ${where.length?'WHERE '+where.join(' AND '):''} ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?`;
 const result=await env.DB.prepare(sql).bind(...args,limit,offset).all();
 const rows=result.results||result||[];
 return json(env,200,{count:rows.length,limit,offset,certificates:rows.map(row=>publicCert(row,true))},extra);
}
async function stats(env,extra){
 const row=await env.DB.prepare(`SELECT COUNT(*) AS total,
 SUM(CASE WHEN status='valid' AND issued <= date('now') AND (expires IS NULL OR expires >= date('now')) THEN 1 ELSE 0 END) AS valid,
 SUM(CASE WHEN status='valid' AND issued > date('now') THEN 1 ELSE 0 END) AS not_yet_valid,
 SUM(CASE WHEN status='revoked' THEN 1 ELSE 0 END) AS revoked,
 SUM(CASE WHEN status='valid' AND expires IS NOT NULL AND expires < date('now') THEN 1 ELSE 0 END) AS expired,
 COUNT(DISTINCT issuer) AS issuers, COUNT(DISTINCT course) AS courses FROM certificates`).first();
 return json(env,200,{stats:{total:Number(row?.total||0),valid:Number(row?.valid||0),notYetValid:Number(row?.not_yet_valid||0),revoked:Number(row?.revoked||0),expired:Number(row?.expired||0),issuers:Number(row?.issuers||0),courses:Number(row?.courses||0)}},extra);
}
async function auditList(env,url,extra){
 const{limit,offset}=page(url),cert=url.searchParams.get('certificateId')||'',action=url.searchParams.get('action')||'';
 const where=[],args=[];if(cert){where.push('UPPER(certificate_id) = UPPER(?)');args.push(cert)}if(action){where.push('action = ?');args.push(action.slice(0,50))}
 const result=await env.DB.prepare(`SELECT * FROM audit_logs ${where.length?'WHERE '+where.join(' AND '):''} ORDER BY id DESC LIMIT ? OFFSET ?`).bind(...args,limit,offset).all();
 return json(env,200,{count:(result.results||[]).length,limit,offset,events:result.results||[]},extra);
}
async function revoke(req,env,id,extra){
 let reason='';
 const len=Number(req.headers.get('Content-Length')||0);if(len>262144)throw json(env,413,{error:'Request body is too large.'},extra);
 const text=await req.text();if(text.length>262144)throw json(env,413,{error:'Request body is too large.'},extra);
 if(text.trim()){let parsed;try{parsed=JSON.parse(text)}catch{return json(env,400,{error:'Send valid JSON.'},extra)}
  if(parsed&&parsed.reason!==undefined&&parsed.reason!==null&&typeof parsed.reason!=='string')return json(env,400,{error:'reason must be text.'},extra);
  reason=String(parsed?.reason||'').trim().slice(0,300)}
 const existing=await env.DB.prepare('SELECT id, status FROM certificates WHERE UPPER(id) = UPPER(?)').bind(String(id).trim()).first();
 if(!existing)return json(env,404,{error:'Certificate not found.'},extra);
 if(existing.status!=='valid')return json(env,409,{error:'Certificate is already revoked.',id:existing.id,status:existing.status},extra);
 const result=await env.DB.prepare("UPDATE certificates SET status='revoked', revoked_at=datetime('now'), revoked_reason=? WHERE id=? AND status='valid'").bind(reason,existing.id).run();
 const changed=result.meta?.changes??1;
 if(!changed)return json(env,409,{error:'Certificate is already revoked.',id:existing.id,status:'revoked'},extra);
 await audit(env,'revoked',existing.id,reason);
 return json(env,200,{id:existing.id,status:'revoked',reason},extra);
}
function safeDecode(s){try{return decodeURIComponent(s)}catch{return null}}
export default{async fetch(req,env){
 const url=new URL(req.url),requestId=crypto.randomUUID();
 if(req.method==='OPTIONS')return new Response(null,{headers:headers(env,{'X-Request-Id':requestId})});
 const scope=url.pathname.startsWith('/api/verify')||url.pathname.startsWith('/api/certificates/')&&req.method==='GET'?'public':'issuer';
 const rl=rate(req,env,scope),extra={'X-Request-Id':requestId,...rl.headers};
 if(!rl.allowed)return json(env,429,{error:'Rate limit exceeded. Try again shortly.'},extra);
 let keys;try{keys=signingKeys(env)}catch(e){return json(env,500,{error:e.message},extra)}
  if(!Object.keys(keys).length||!env.ISSUER_API_KEY||!env.DB)return json(env,500,{error:'Backend is not configured yet.'},extra);
 try{
  if(url.pathname==='/health'&&req.method==='GET')return json(env,200,{ok:true,service:'certverify',version:VERSION,features:['expiry','lookup','search','stats','bulk','audit','revocation','key-rotation','short-qr','not-yet-valid','case-insensitive-id','csv-shape-validation','public-revocation-privacy','atomic-bulk','custom-certificate-id'],activeKid:env.ACTIVE_KID||'v1',keyIds:Object.keys(keys).sort()},extra);
  if(url.pathname==='/api/verify'&&['GET','POST'].includes(req.method))return await verify(req,env,url,extra);
  const byId=url.pathname.match(/^\/api\/certificates\/([^/]+)$/);
  if(byId&&req.method==='GET'){const id=safeDecode(byId[1]);if(id===null)return json(env,400,{error:'Certificate ID is not valid.'},extra);return await lookup(env,id,extra)}
  const isIssuerRoute=url.pathname.startsWith('/api/');
  if(isIssuerRoute&&!await issuer(req,env))return json(env,401,{error:'Issuer authorisation required.'},extra);
  if(url.pathname==='/api/certificates'&&req.method==='POST')return await issue(req,env,extra);
  if(url.pathname==='/api/certificates/bulk'&&req.method==='POST')return await bulk(req,env,extra);
  if(url.pathname==='/api/certificates'&&req.method==='GET')return await list(env,url,extra);
  if(url.pathname==='/api/stats'&&req.method==='GET')return await stats(env,extra);
  if(url.pathname==='/api/audit'&&req.method==='GET')return await auditList(env,url,extra);
  const m=url.pathname.match(/^\/api\/certificates\/([^/]+)\/revoke$/);
  if(m&&req.method==='POST'){const id=safeDecode(m[1]);if(id===null)return json(env,400,{error:'Certificate ID is not valid.'},extra);return await revoke(req,env,id,extra)}
  return json(env,404,{error:'Not found.'},extra);
 }catch(e){if(e instanceof Response)return e;console.error(e);return json(env,500,{error:'Internal server error.'},extra)}
}};
