// CertVerify token: base64url(payload).base64url(HMAC-SHA256 signature)
// New payloads use compact keys to keep QR codes less dense. Verification
// accepts both compact v3 payloads and older long-key payloads.
function b64urlEncode(str){const b=typeof Buffer!=='undefined'?Buffer.from(str,'utf8').toString('base64'):btoa(unescape(encodeURIComponent(str)));return b.replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');}
function b64urlDecode(str){const b=str.replace(/-/g,'+').replace(/_/g,'/');const pad='='.repeat((4-b.length%4)%4);return typeof Buffer!=='undefined'?Buffer.from(b+pad,'base64').toString('utf8'):decodeURIComponent(escape(atob(b+pad)));}
async function hmac(secret,message){
 if(typeof require!=='undefined'&&typeof window==='undefined'){const c=require('crypto');return c.createHmac('sha256',secret).update(message).digest('base64url');}
 const enc=new TextEncoder();const key=await crypto.subtle.importKey('raw',enc.encode(secret),{name:'HMAC',hash:'SHA-256'},false,['sign']);
 const sig=await crypto.subtle.sign('HMAC',key,enc.encode(message));
 return btoa(String.fromCharCode(...new Uint8Array(sig))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
}
function isDate(s){if(!/^\d{4}-\d{2}-\d{2}$/.test(s||''))return false;const d=new Date(s+'T00:00:00Z');return !isNaN(d)&&d.toISOString().slice(0,10)===s;}
function validateCertificate(data){
 if(!data||typeof data!=='object')throw new Error('Certificate data is required.');
 const clean=(v,max)=>String(v??'').trim().slice(0,max);
 const out={name:clean(data.name,120),course:clean(data.course,160),issuer:clean(data.issuer,120),grade:clean(data.grade,40),courseCode:clean(data.courseCode,40),issued:clean(data.issued,10)||new Date().toISOString().slice(0,10),expires:clean(data.expires,10)};
 if(!out.name||!out.course||!out.issuer)throw new Error('Name, course and issuer are required.');
 if(!isDate(out.issued))throw new Error('Issue date must be a real date.');
 if(out.expires&&(!isDate(out.expires)||out.expires<out.issued))throw new Error('Expiry date must be on or after the issue date.');
 return out;
}
function cleanKid(kid){const out=String(kid||'v1').trim();if(!/^[A-Za-z0-9._-]{1,32}$/.test(out))throw new Error('Key ID must be 1-32 letters, numbers, dots, underscores or hyphens.');return out;}
function compactPayload(payload){
 const out={v:3,kid:cleanKid(payload.kid),i:payload.id,n:payload.name,c:payload.course,u:payload.issuer,d:payload.issued};
 if(payload.grade)out.g=payload.grade;
 if(payload.courseCode)out.cc=payload.courseCode;
 if(payload.expires)out.x=payload.expires;
 return out;
}
function normalizePayload(payload){
 if(!payload||typeof payload!=='object')throw new Error('Payload is not an object.');
 if(payload.i!==undefined||payload.n!==undefined){
  return{v:payload.v||3,kid:payload.kid||'v1',id:payload.i||'',name:payload.n||'',course:payload.c||'',issuer:payload.u||'',grade:payload.g||'',courseCode:payload.cc||'',issued:payload.d||'',expires:payload.x||''};
 }
 return{...payload,kid:payload.kid||'v1',grade:payload.grade||'',courseCode:payload.courseCode||'',expires:payload.expires||''};
}
function keyMap(secret,options={}){
 const keys={};
 if(secret&&typeof secret==='object'&&!Array.isArray(secret))Object.assign(keys,secret);
 else if(secret)keys.v1=secret;
 if(options.keys&&typeof options.keys==='object')Object.assign(keys,options.keys);
 if(options.legacyKeys&&typeof options.legacyKeys==='object')Object.assign(keys,options.legacyKeys);
 if(options.secret&&!keys.v1)keys.v1=options.secret;
 return keys;
}
async function issueCertificate(data,secret,options={}){
 if(!secret)throw new Error('Issuer secret key is required in demo mode.');
 const clean=validateCertificate(data),kid=cleanKid(options.kid||data.kid||'v1');
 const payload={v:3,kid,id:data.id||('CV-'+Date.now().toString(36).toUpperCase()+'-'+Math.random().toString(36).slice(2,8).toUpperCase()),...clean};
 const body=b64urlEncode(JSON.stringify(compactPayload(payload)));
 return{payload,token:body+'.'+await hmac(secret,body)};
}
async function verifyToken(token,secret,options={}){
 try{
  const parts=String(token).trim().split('.');if(parts.length!==2||!parts[0]||!parts[1])return{valid:false,status:'invalid',reason:'Token format is not correct.'};
  let raw;try{raw=JSON.parse(b64urlDecode(parts[0]));}catch{return{valid:false,status:'invalid',reason:'Token could not be read.'};}
  const payload=normalizePayload(raw),kid=payload.kid||'v1',keys=keyMap(secret,options),key=keys[kid];
  if(!key)return{valid:false,status:'unknown_key',kid,reason:`Unknown signing key ID "${kid}". Add this legacy key or ask the issuer to verify the certificate.`,payload};
  const expected=await hmac(key,parts[0]);
  if(expected!==parts[1])return{valid:false,status:'invalid',kid,reason:'Signature does not match. The certificate details may have been changed, or the wrong issuer key was used.',payload};
  const today=options.today||new Date().toISOString().slice(0,10);
  if(payload.expires&&payload.expires<today)return{valid:false,status:'expired',kid,reason:'This certificate has expired.',payload};
  if((options.revokedIds||[]).includes(payload.id))return{valid:false,status:'revoked',kid,reason:'This certificate has been revoked.',payload};
  return{valid:true,status:'valid',kid,payload};
 }catch(e){return{valid:false,status:'invalid',reason:e.message||'Token could not be read.'};}
}
function shortVerificationUrl(baseUrl,id){const u=new URL(baseUrl);u.search='';u.hash='';u.searchParams.set('id',id);return u.toString();}
function tokenVerificationUrl(baseUrl,token,id){const u=new URL(baseUrl);u.search='';u.hash='';u.searchParams.set('token',token);if(id)u.searchParams.set('id',id);return u.toString();}
function qrDensity(url){
 const length=String(url).length;
 if(length<=140)return{level:'good',length,warning:''};
 if(length<=240)return{level:'medium',length,warning:'This QR link is moderately dense. Print it larger and test scanning before issuing.'};
 return{level:'dense',length,warning:'This QR code is dense and may be hard to scan on older cameras or low-resolution prints. Use the short ID link, shorten course/name text, print at least 30 mm wide, and test scanning.'};
}
if(typeof module!=='undefined')module.exports={issueCertificate,verifyToken,validateCertificate,b64urlEncode,b64urlDecode,compactPayload,normalizePayload,cleanKid,shortVerificationUrl,tokenVerificationUrl,qrDensity};
