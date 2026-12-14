// CertVerify token format: base64url(payload).base64url(HMAC-SHA256 signature)
// Works in browser (Web Crypto) and Node (crypto) for tests.
function b64urlEncode(str){const b=typeof Buffer!=='undefined'?Buffer.from(str,'utf8').toString('base64'):btoa(unescape(encodeURIComponent(str)));return b.replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');}
function b64urlDecode(str){const b=str.replace(/-/g,'+').replace(/_/g,'/');return typeof Buffer!=='undefined'?Buffer.from(b,'base64').toString('utf8'):decodeURIComponent(escape(atob(b)));}
async function hmac(secret,message){
 if(typeof require!=='undefined'&&typeof window==='undefined'){const c=require('crypto');return c.createHmac('sha256',secret).update(message).digest('base64url');}
 const enc=new TextEncoder();const key=await crypto.subtle.importKey('raw',enc.encode(secret),{name:'HMAC',hash:'SHA-256'},false,['sign']);
 const sig=await crypto.subtle.sign('HMAC',key,enc.encode(message));
 return btoa(String.fromCharCode(...new Uint8Array(sig))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
}
async function issueCertificate(data,secret){
 const payload={v:1,id:data.id||('CV-'+Date.now().toString(36).toUpperCase()),name:data.name,course:data.course,issuer:data.issuer,issued:data.issued||new Date().toISOString().slice(0,10),grade:data.grade||''};
 const body=b64urlEncode(JSON.stringify(payload));const sig=await hmac(secret,body);
 return {payload,token:body+'.'+sig};
}
async function verifyToken(token,secret){
 try{const [body,sig]=String(token).trim().split('.');if(!body||!sig)return{valid:false,reason:'Token format is not correct.'};
 const expected=await hmac(secret,body);
 if(expected!==sig)return{valid:false,reason:'Signature does not match. The certificate details may have been changed, or the wrong issuer key was used.'};
 return{valid:true,payload:JSON.parse(b64urlDecode(body))};}
 catch(e){return{valid:false,reason:'Token could not be read.'};}
}
if(typeof module!=='undefined')module.exports={issueCertificate,verifyToken,b64urlEncode,b64urlDecode};
