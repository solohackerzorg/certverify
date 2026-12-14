// CertVerify API: Cloudflare Worker + D1.
// Secrets: SIGNING_SECRET, ISSUER_API_KEY. Binding: DB.
// Optional vars: ALLOWED_ORIGIN, RATE_LIMIT_PER_MINUTE.
const enc=new TextEncoder(), VERSION='1.0.0', buckets=new Map();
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
 try{return await req.json()}catch{throw json(env,400,{error:'Send valid JSON.'},extra)}
}
const isDate=s=>{if(!/^\d{4}-\d{2}-\d{2}$/.test(s||''))return false;const d=new Date(s+'T00:00:00Z');return !isNaN(d)&&d.toISOString().slice(0,10)===s};
function validate(data){
 if(!data||typeof data!=='object'||Array.isArray(data))return{error:'Certificate data must be an object.'};
 const fields={name:120,course:160,issuer:120,grade:40,courseCode:40,recipientEmail:160};
 const out={};
 for(const[k,max]of Object.entries(fields)){const v=data[k]??'';if(typeof v!=='string')return{error:`${k} must be text.`};out[k]=v.trim();if(out[k].length>max)return{error:`${k} is too long.`}}
 if(!out.name||!out.course||!out.issuer)return{error:'name, course and issuer are required.'};
 if(out.recipientEmail&&!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(out.recipientEmail))return{error:'recipientEmail is not valid.'};
 out.issued=typeof data.issued==='string'&&data.issued?data.issued:new Date().toISOString().slice(0,10);
 out.expires=typeof data.expires==='string'?data.expires:'';
 if(!isDate(out.issued))return{error:'issued must be a real YYYY-MM-DD date.'};
 if(out.expires&&(!isDate(out.expires)||out.expires<out.issued))return{error:'expires must be a real date on or after issued.'};
 let metadata={};
 if(data.metadata!==undefined){if(!data.metadata||typeof data.metadata!=='object'||Array.isArray(data.metadata))return{error:'metadata must be an object.'};if(JSON.stringify(data.metadata).length>2000)return{error:'metadata is too large.'};metadata=data.metadata}
 return{value:{...out,metadata}};
}
async function audit(env,action,certId,detail=''){try{await env.DB.prepare('INSERT INTO audit_logs (action, certificate_id, detail) VALUES (?, ?, ?)').bind(action,certId||null,String(detail).slice(0,500)).run()}catch{/* audit must not break core flow if migration pending */}}
function publicCert(row,includeMetadata=false){if(!row)return null;let metadata={};try{metadata=JSON.parse(row.metadata||'{}')}catch{}const expired=!!row.expires&&row.expires<new Date().toISOString().slice(0,10);return{id:row.id,name:row.name,course:row.course,issuer:row.issuer,grade:row.grade||'',courseCode:row.course_code||'',issued:row.issued,expires:row.expires||'',status:expired&&row.status==='valid'?'expired':row.status,...(includeMetadata?{metadata}:{}),createdAt:row.created_at||null,revokedAt:row.revoked_at||null,revokedReason:row.revoked_reason||''}}
async function createOne(env,input){
 const p={v:2,id:'CV-'+crypto.randomUUID().replace(/-/g,'').slice(0,16).toUpperCase(),name:input.name,course:input.course,issuer:input.issuer,issued:input.issued,expires:input.expires,grade:input.grade,courseCode:input.courseCode};
 const encoded=b64url(enc.encode(JSON.stringify(p))),token=encoded+'.'+await hmac(env.SIGNING_SECRET,encoded);
 await env.DB.prepare(`INSERT INTO certificates (id,name,course,issuer,grade,course_code,recipient_email,issued,expires,metadata,token,status) VALUES (?,?,?,?,?,?,?,?,?,?,?,'valid')`)
 .bind(p.id,p.name,p.course,p.issuer,p.grade,p.courseCode,input.recipientEmail,p.issued,p.expires||null,JSON.stringify(input.metadata),token).run();
 await audit(env,'issued',p.id,p.issuer);
 return{certificate:{...p,metadata:input.metadata,status:'valid'},token,verificationPath:`/api/verify?token=${encodeURIComponent(token)}`};
}
async function issue(req,env,extra){const data=await body(req,env,extra),v=validate(data);if(v.error)return json(env,400,{error:v.error},extra);return json(env,201,await createOne(env,v.value),extra)}
async function bulk(req,env,extra){
 const data=await body(req,env,extra),items=Array.isArray(data)?data:data.certificates;
 if(!Array.isArray(items)||!items.length||items.length>100)return json(env,400,{error:'Send certificates array with 1 to 100 items.'},extra);
 const checked=items.map((x,i)=>({i,...validate(x)}));const bad=checked.filter(x=>x.error);
 if(bad.length)return json(env,400,{error:'No certificates were issued because some rows are invalid.',errors:bad.map(x=>({index:x.i,error:x.error}))},extra);
 const results=[];for(const x of checked)results.push(await createOne(env,x.value));
 await audit(env,'bulk_issued',null,`${results.length} certificates`);
 return json(env,201,{count:results.length,certificates:results},extra);
}
async function verify(req,env,url,extra){
 let token=url.searchParams.get('token')||'';
 if(!token&&req.method==='POST'){const d=await body(req,env,extra);token=d.token||''}
 const parts=String(token).trim().split('.');
 if(parts.length!==2||!parts[0]||!parts[1])return json(env,400,{valid:false,status:'invalid',reason:'Token format is not correct.'},extra);
 const expected=await hmac(env.SIGNING_SECRET,parts[0]);
 if(!await same(parts[1],expected)){await audit(env,'verification_failed',null,'signature');return json(env,200,{valid:false,status:'invalid',reason:'Signature does not match. Details may have been changed.'},extra)}
 let payload;try{payload=JSON.parse(decode(parts[0]))}catch{return json(env,200,{valid:false,status:'invalid',reason:'Token could not be read.'},extra)}
 const row=await env.DB.prepare('SELECT * FROM certificates WHERE id = ?').bind(payload.id).first();
 if(!row){await audit(env,'verification_failed',payload.id,'not_found');return json(env,200,{valid:false,status:'not_found',reason:'Certificate ID is not in the issuer record.'},extra)}
 const cert=publicCert(row);
 if(cert.status!=='valid'){await audit(env,'verification_failed',payload.id,cert.status);return json(env,200,{valid:false,status:cert.status,reason:cert.status==='expired'?'This certificate has expired.':'This certificate has been revoked.',certificate:cert},extra)}
 await audit(env,'verified',payload.id,'token');
 return json(env,200,{valid:true,status:'valid',certificate:cert},extra);
}
async function lookup(env,id,extra){
 const row=await env.DB.prepare('SELECT * FROM certificates WHERE id = ?').bind(id).first();
 if(!row)return json(env,404,{found:false,error:'Certificate not found.'},extra);
 const cert=publicCert(row);return json(env,200,{found:true,valid:cert.status==='valid',status:cert.status,certificate:cert},extra);
}
function page(url){const limit=Math.max(1,Math.min(100,Number(url.searchParams.get('limit'))||25)),offset=Math.max(0,Number(url.searchParams.get('offset'))||0);return{limit,offset}}
async function list(env,url,extra){
 const{limit,offset}=page(url),q=(url.searchParams.get('q')||'').trim().slice(0,120),status=url.searchParams.get('status')||'',issuerName=(url.searchParams.get('issuer')||'').trim().slice(0,120);
 if(status&&!['valid','revoked','expired'].includes(status))return json(env,400,{error:'status must be valid, revoked or expired.'},extra);
 const where=[],args=[];
 if(q){where.push('(id LIKE ? OR name LIKE ? OR course LIKE ? OR issuer LIKE ?)');args.push(...Array(4).fill(`%${q}%`))}
 if(issuerName){where.push('issuer = ?');args.push(issuerName)}
 if(status==='revoked'){where.push("status = 'revoked'")}
 if(status==='expired'){where.push("status = 'valid' AND expires IS NOT NULL AND expires < date('now')")}
 if(status==='valid'){where.push("status = 'valid' AND (expires IS NULL OR expires >= date('now'))")}
 const sql=`SELECT * FROM certificates ${where.length?'WHERE '+where.join(' AND '):''} ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?`;
 const result=await env.DB.prepare(sql).bind(...args,limit,offset).all();
 const rows=result.results||result||[];
 return json(env,200,{count:rows.length,limit,offset,certificates:rows.map(row=>publicCert(row,true))},extra);
}
async function stats(env,extra){
 const row=await env.DB.prepare(`SELECT COUNT(*) AS total,
 SUM(CASE WHEN status='valid' AND (expires IS NULL OR expires >= date('now')) THEN 1 ELSE 0 END) AS valid,
 SUM(CASE WHEN status='revoked' THEN 1 ELSE 0 END) AS revoked,
 SUM(CASE WHEN status='valid' AND expires IS NOT NULL AND expires < date('now') THEN 1 ELSE 0 END) AS expired,
 COUNT(DISTINCT issuer) AS issuers, COUNT(DISTINCT course) AS courses FROM certificates`).first();
 return json(env,200,{stats:{total:Number(row?.total||0),valid:Number(row?.valid||0),revoked:Number(row?.revoked||0),expired:Number(row?.expired||0),issuers:Number(row?.issuers||0),courses:Number(row?.courses||0)}},extra);
}
async function auditList(env,url,extra){
 const{limit,offset}=page(url),cert=url.searchParams.get('certificateId')||'',action=url.searchParams.get('action')||'';
 const where=[],args=[];if(cert){where.push('certificate_id = ?');args.push(cert)}if(action){where.push('action = ?');args.push(action.slice(0,50))}
 const result=await env.DB.prepare(`SELECT * FROM audit_logs ${where.length?'WHERE '+where.join(' AND '):''} ORDER BY id DESC LIMIT ? OFFSET ?`).bind(...args,limit,offset).all();
 return json(env,200,{count:(result.results||[]).length,limit,offset,events:result.results||[]},extra);
}
async function revoke(req,env,id,extra){
 let reason='';try{reason=String((await req.json()).reason||'').trim().slice(0,300)}catch{}
 const result=await env.DB.prepare("UPDATE certificates SET status='revoked', revoked_at=datetime('now'), revoked_reason=? WHERE id=? AND status='valid'").bind(reason,id).run();
 const changed=result.meta?.changes??1;
 if(!changed){const row=await env.DB.prepare('SELECT status FROM certificates WHERE id = ?').bind(id).first();return row?json(env,409,{error:'Certificate is already revoked.',id,status:row.status},extra):json(env,404,{error:'Certificate not found.'},extra)}
 await audit(env,'revoked',id,reason);
 return json(env,200,{id,status:'revoked',reason},extra);
}
export default{async fetch(req,env){
 const url=new URL(req.url),requestId=crypto.randomUUID();
 if(req.method==='OPTIONS')return new Response(null,{headers:headers(env,{'X-Request-Id':requestId})});
 const scope=url.pathname.startsWith('/api/verify')||url.pathname.startsWith('/api/certificates/')&&req.method==='GET'?'public':'issuer';
 const rl=rate(req,env,scope),extra={'X-Request-Id':requestId,...rl.headers};
 if(!rl.allowed)return json(env,429,{error:'Rate limit exceeded. Try again shortly.'},extra);
 if(!env.SIGNING_SECRET||!env.ISSUER_API_KEY||!env.DB)return json(env,500,{error:'Backend is not configured yet.'},extra);
 try{
  if(url.pathname==='/health'&&req.method==='GET')return json(env,200,{ok:true,service:'certverify',version:VERSION,features:['expiry','lookup','search','stats','bulk','audit','revocation']},extra);
  if(url.pathname==='/api/verify'&&['GET','POST'].includes(req.method))return verify(req,env,url,extra);
  const byId=url.pathname.match(/^\/api\/certificates\/([^/]+)$/);
  if(byId&&req.method==='GET')return lookup(env,decodeURIComponent(byId[1]),extra);
  const isIssuerRoute=url.pathname.startsWith('/api/');
  if(isIssuerRoute&&!await issuer(req,env))return json(env,401,{error:'Issuer authorisation required.'},extra);
  if(url.pathname==='/api/certificates'&&req.method==='POST')return issue(req,env,extra);
  if(url.pathname==='/api/certificates/bulk'&&req.method==='POST')return bulk(req,env,extra);
  if(url.pathname==='/api/certificates'&&req.method==='GET')return list(env,url,extra);
  if(url.pathname==='/api/stats'&&req.method==='GET')return stats(env,extra);
  if(url.pathname==='/api/audit'&&req.method==='GET')return auditList(env,url,extra);
  const m=url.pathname.match(/^\/api\/certificates\/([^/]+)\/revoke$/);
  if(m&&req.method==='POST')return revoke(req,env,decodeURIComponent(m[1]),extra);
  return json(env,404,{error:'Not found.'},extra);
 }catch(e){if(e instanceof Response)return e;console.error(e);return json(env,500,{error:'Internal server error.'},extra)}
}};
