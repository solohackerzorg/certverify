const $=id=>document.getElementById(id);
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
let last=null,bulkResults=[],csvRows=[];
const store={get(k,d){try{return JSON.parse(localStorage.getItem(k))??d}catch{return d}},set(k,v){localStorage.setItem(k,JSON.stringify(v))}};
$('issued').value=new Date().toISOString().slice(0,10);
const params=new URLSearchParams(location.search);if(params.get('token'))$('tokenIn').value=params.get('token');
if(params.get('id'))$('lookupId').value=params.get('id');
function settings(){return{mode:$('mode').value,apiBase:$('apiBase').value.trim().replace(/\/$/,''),apiKey:$('apiKey').value}}
function applySettings(){
 const s=store.get('certverify-settings',{mode:'demo',apiBase:''});$('mode').value=s.mode;$('apiBase').value=s.apiBase||'';
 $('apiKey').value=sessionStorage.getItem('certverify-api-key')||'';
 updateMode();
}
function updateMode(){
 const api=$('mode').value==='api';
 $('modeLabel').textContent=api?'Issuer API mode':'Demo mode';
 $('modeText').textContent=api?'Issuing and records use your backend API. Signing secret stays on the server.':'Signing happens in this browser for demonstration. Connect the backend API for production issuing.';
 $('demoKeyGrid').hidden=api;$('verifySecretWrap').hidden=api;$('legacyKeysWrap').hidden=api;
}
$('mode').onchange=updateMode;
$('saveSettings').onclick=()=>{const s=settings();store.set('certverify-settings',{mode:s.mode,apiBase:s.apiBase});sessionStorage.setItem('certverify-api-key',s.apiKey);updateMode();const insecure=/^http:\/\//i.test(s.apiBase)&&!/^http:\/\/(localhost|127\.0\.0\.1)([:/]|$)/i.test(s.apiBase);$('settingsMsg').textContent='Settings saved. Issuer key is kept only for this tab session.'+(insecure?' Warning: this API base uses plain HTTP, so the issuer key would travel unencrypted. Use HTTPS.':'');refreshIssuer();};
async function api(path,options={}){
 const s=settings();if(!s.apiBase)throw new Error('Enter the API base URL first.');
 const headers={'Content-Type':'application/json',...(options.auth&&s.apiKey?{Authorization:'Bearer '+s.apiKey}:{})};
 const controller=typeof AbortController!=='undefined'?new AbortController():null;
 const timer=controller?setTimeout(()=>controller.abort(),15000):null;
 let r;try{r=await fetch(s.apiBase+path,{...options,headers,...(controller?{signal:controller.signal}:{})});}
 catch(e){if(e&&e.name==='AbortError')throw new Error('API request timed out after 15 seconds. Check the API base URL and try again.');throw e;}
 finally{if(timer)clearTimeout(timer);}
 const data=await r.json().catch(()=>({}));
 if(!r.ok)throw new Error(data.error||('API request failed with '+r.status));
 return data;
}
$('testApi').onclick=async()=>{try{const d=await api('/health');$('settingsMsg').textContent=`API connected: ${d.service} v${d.version||''}`;}catch(e){$('settingsMsg').textContent=e.message;}};
function certData(){return{name:$('name').value,course:$('course').value,issuer:$('issuer').value,grade:$('grade').value,courseCode:$('courseCode').value,recipientEmail:$('recipientEmail').value,issued:$('issued').value,expires:$('expires').value}}
function baseUrl(){return location.origin+location.pathname}
function shareUrl(token,id,mode){return mode==='token'?tokenVerificationUrl(baseUrl(),token,id):shortVerificationUrl(baseUrl(),id)}
function legacyKeys(){const raw=$('legacyKeys').value.trim();if(!raw)return{};const parsed=JSON.parse(raw);if(!parsed||typeof parsed!=='object'||Array.isArray(parsed))throw new Error('Legacy signing keys must be a JSON object mapping key IDs to secrets.');return parsed;}
function drawQr(el,link,size){el.innerHTML='';if(typeof QRCode==='undefined'){el.textContent='QR code unavailable offline. Use this verification link: '+link;return;}new QRCode(el,{text:link,width:size,height:size,correctLevel:QRCode.CorrectLevel.M});}
function updateQr(){
 if(!last)return;const link=shareUrl(last.token,last.certificate.id,$('qrMode').value),density=qrDensity(link);
 $('shareLink').value=link;$('qrWarning').textContent=density.warning||`QR link length: ${density.length} characters (${density.level} density).`;
 drawQr($('qr'),link,240);drawQr($('printQr'),link,150);$('printLink').textContent='Verify this certificate: '+link;
}
function isRevoked(id){return store.get('certverify-revoked',[]).some(x=>String(x).toUpperCase()===String(id).toUpperCase());}
function saveDemoRecord(cert,token){const rows=store.get('certverify-records',[]).filter(r=>r.id!==cert.id);rows.unshift({...cert,token,status:cert.status||'valid'});store.set('certverify-records',rows.slice(0,200));}
function showIssued(cert,token){
 last={certificate:cert,token};$('issuedBox').hidden=false;$('tokenOut').value=token;$('tokenIn').value=token;$('lookupId').value=cert.id;
 const today=new Date().toISOString().slice(0,10),status=cert.status||(cert.issued>today?'not_yet_valid':cert.expires&&cert.expires<today?'expired':'valid');
 $('issuedSummary').innerHTML=`<strong>${esc(cert.name)}</strong> · ${esc(cert.course)}<br><span class="badge ${esc(status)}">${esc(status)}</span> ID ${esc(cert.id)} · Issued ${esc(cert.issued)}${cert.expires?' · Expires '+esc(cert.expires):''}`;
 $('printName').textContent=cert.name;$('printCourse').textContent=cert.course;$('printIssuer').textContent=cert.issuer;$('printId').textContent=cert.id;
 $('printMeta').textContent=`Grade: ${cert.grade||'Not stated'}${cert.courseCode?' · Course code: '+cert.courseCode:''} · Issued: ${cert.issued}${cert.expires?' · Expires: '+cert.expires:''}`;
 updateQr();
}
$('issue').onclick=async()=>{
 try{$('issueMsg').textContent='Issuing...';const data=certData();
  if(settings().mode==='api'){const d=await api('/api/certificates',{method:'POST',auth:true,body:JSON.stringify(data)});showIssued(d.certificate,d.token);}
  else{const d=await issueCertificate(data,$('secret').value,{kid:$('kid').value});saveDemoRecord(d.payload,d.token);showIssued(d.payload,d.token);}
  $('issueMsg').textContent='Certificate issued successfully.';refreshIssuer();
 }catch(e){$('issueMsg').textContent=e.message;}
};
async function copyText(text,msg){try{await navigator.clipboard.writeText(text);alert(msg);}catch{alert('Copy failed. Select the text and copy it manually.');}}
$('copyToken').onclick=()=>copyText($('tokenOut').value,'Token copied.');
$('copyLink').onclick=()=>copyText($('shareLink').value,'Verification link copied.');
$('shareLinkBtn').onclick=async()=>{const data={title:'Certificate verification',text:'Verify this certificate',url:$('shareLink').value};try{if(navigator.share)await navigator.share(data);else await copyText(data.url,'Verification link copied.');}catch(e){if(e&&e.name!=='AbortError')await copyText(data.url,'Verification link copied.');}};
$('downloadCert').onclick=()=>{if(!last)return;const c=last.certificate;const text=`Certificate record\nID: ${c.id}\nName: ${c.name}\nCourse: ${c.course}\nIssuer: ${c.issuer}\nIssued: ${c.issued}\nExpires: ${c.expires||'No expiry'}\nGrade: ${c.grade||''}\nCourse code: ${c.courseCode||''}\nShort verification link: ${shareUrl(last.token,c.id)}\nToken verification link: ${shareUrl(last.token,c.id,'token')}\nToken: ${last.token}`;download(text,'certificate-record.txt','text/plain');};
$('printCert').onclick=()=>window.print();
$('qrMode').onchange=updateQr;
function download(text,name,type){const a=document.createElement('a');a.href=URL.createObjectURL(new Blob([text],{type}));a.download=name;a.click();setTimeout(()=>URL.revokeObjectURL(a.href),1000);}
$('csvFile').onchange=async e=>{const f=e.target.files[0];if(f)$('csvText').value=await f.text();previewCsv();};
function previewCsv(){
 try{csvRows=parseCSV($('csvText').value);if(!csvRows.length)throw new Error('No CSV rows found.');
  $('bulkBox').innerHTML='<table><thead><tr><th>#</th><th>Name</th><th>Course</th><th>Issuer</th><th>Issued</th><th>Expires</th></tr></thead><tbody>'+csvRows.map((r,i)=>`<tr><td>${i+1}</td><td>${esc(r.name)}</td><td>${esc(r.course)}</td><td>${esc(r.issuer)}</td><td>${esc(r.issued)}</td><td>${esc(r.expires)}</td></tr>`).join('')+'</tbody></table>';
 }catch(e){csvRows=[];$('bulkBox').innerHTML='<p class="message">'+esc(e.message)+'</p>';}
}
$('previewCsv').onclick=previewCsv;
$('bulkIssue').onclick=async()=>{
 try{previewCsv();if(!csvRows.length)throw new Error('No valid CSV rows to issue. Fix the CSV and preview again.');if(csvRows.length>100)throw new Error('Bulk issuing supports up to 100 rows at a time.');
  {const demo=settings().mode!=='api',seen=new Set();
   const existing=demo?new Set([...store.get('certverify-records',[]).map(r=>String(r.id).toUpperCase()),...store.get('certverify-revoked',[]).map(id=>String(id).toUpperCase())]):new Set();
   csvRows.forEach((row,i)=>{if(demo){try{validateCertificate(row);}catch(e){throw new Error('Row '+(i+1)+': '+e.message);}}if(row.id&&!/^[A-Za-z0-9][A-Za-z0-9-]{0,63}$/.test(row.id))throw new Error('Row '+(i+1)+': certificate ID must be 1-64 letters, numbers or hyphens, starting with a letter or number.');if(row.id){const key=row.id.toUpperCase();if(seen.has(key))throw new Error('Row '+(i+1)+': duplicate certificate ID "'+row.id+'" in this CSV.');if(existing.has(key))throw new Error('Row '+(i+1)+': certificate ID "'+row.id+'" already exists in demo records or the revoked list. Use a new ID so the earlier certificate is not overwritten.');seen.add(key);}});}
  if(settings().mode==='api'){const d=await api('/api/certificates/bulk',{method:'POST',auth:true,body:JSON.stringify({certificates:csvRows})});bulkResults=d.certificates;}
  else{bulkResults=[];for(const row of csvRows){const d=await issueCertificate(row,$('secret').value,{kid:$('kid').value});bulkResults.push({certificate:d.payload,token:d.token});saveDemoRecord(d.payload,d.token);}}
  $('downloadBulk').disabled=false;
  $('bulkBox').innerHTML=`<p><strong>${bulkResults.length} certificates issued.</strong></p><table><thead><tr><th>ID</th><th>Name</th><th>Course</th><th>Verification link</th></tr></thead><tbody>`+bulkResults.map(r=>`<tr><td>${esc(r.certificate.id)}</td><td>${esc(r.certificate.name)}</td><td>${esc(r.certificate.course)}</td><td><a href="${esc(shareUrl(r.token,r.certificate.id))}">Open</a></td></tr>`).join('')+'</tbody></table>';
  refreshIssuer();
 }catch(e){$('bulkBox').innerHTML='<p class="message">'+esc(e.message)+'</p>';}
};
$('downloadBulk').onclick=()=>{const rows=bulkResults.map(r=>({id:r.certificate.id,name:r.certificate.name,course:r.certificate.course,issuer:r.certificate.issuer,issued:r.certificate.issued,expires:r.certificate.expires||'',verificationLink:shareUrl(r.token,r.certificate.id),tokenVerificationLink:shareUrl(r.token,r.certificate.id,'token'),token:r.token}));download(toCSV(rows,['id','name','course','issuer','issued','expires','verificationLink','tokenVerificationLink','token']),'certverify-bulk-results.csv','text/csv');};
function addHistory(label,status){
 const rows=store.get('certverify-history',[]);rows.unshift({label,status,at:new Date().toLocaleString()});store.set('certverify-history',rows.slice(0,20));renderHistory();
}
function renderHistory(){
 const rows=store.get('certverify-history',[]);
 $('history').innerHTML=rows.length?rows.map(r=>`<div><span class="badge ${esc(r.status)}">${esc(r.status)}</span> ${esc(r.label)}<small>${esc(r.at)}</small></div>`).join(''):'<p class="note">No verifications yet in this browser.</p>';
}
$('clearHistory').onclick=()=>{store.set('certverify-history',[]);renderHistory();};
function showResult(valid,status,cert,reason,untrusted=false){
 const box=$('result');box.hidden=false;box.className=valid?'':'bad';
 box.innerHTML=cert?`<h3>${valid?'Certificate verified':'Certificate not valid'} <span class="badge ${esc(status)}">${esc(status)}</span></h3>${untrusted?'<p class="note">The details below are only what the presented token claims. They are not trusted.</p>':''}<p><strong>${esc(cert.name)}</strong><br>${esc(cert.course)}${cert.courseCode?' ('+esc(cert.courseCode)+')':''}<br>Issued by ${esc(cert.issuer)} on ${esc(cert.issued)}${cert.expires?'<br>Expires: '+esc(cert.expires):''}<br>Grade: ${esc(cert.grade||'Not stated')}<br>Certificate ID: ${esc(cert.id)}</p>${reason?'<p>'+esc(reason)+'</p>':''}`
 :`<h3>Verification failed <span class="badge ${esc(status)}">${esc(status)}</span></h3><p>${esc(reason)}</p>`;
 addHistory(cert?`${cert.name} · ${cert.id}`:'Token verification',status);
}
$('verify').onclick=async()=>{
 try{
  if(settings().mode==='api'){const d=await api('/api/verify',{method:'POST',body:JSON.stringify({token:$('tokenIn').value})});showResult(d.valid,d.status,d.certificate,d.reason);}
  else{const revoked=store.get('certverify-revoked',[]);const d=await verifyToken($('tokenIn').value,$('verifySecret').value,{revokedIds:revoked,legacyKeys:legacyKeys()});showResult(d.valid,d.status,d.payload,d.reason,!d.valid&&!!d.payload);}
 }catch(e){showResult(false,'invalid',null,e.message);}
};
$('lookup').onclick=async()=>{
 const id=$('lookupId').value.trim();if(!id)return;
 try{
  if(settings().mode==='api'){const d=await api('/api/certificates/'+encodeURIComponent(id));showResult(d.valid,d.status,d.certificate,d.valid?'':'This certificate is '+d.status+'.');}
  else{const row=store.get('certverify-records',[]).find(r=>String(r.id).toUpperCase()===id.toUpperCase());if(!row)throw new Error('Certificate ID was not found in this browser demo records.');const today=new Date().toISOString().slice(0,10),expired=row.expires&&row.expires<today;const status=isRevoked(row.id)?'revoked':row.issued>today?'not_yet_valid':expired?'expired':'valid';showResult(status==='valid',status,row,status==='valid'?'':'This certificate is '+status+'.');}
 }catch(e){showResult(false,'not_found',null,e.message);}
};
function renderStats(s){$('stats').innerHTML=[['total','Total'],['valid','Valid'],['notYetValid','Not yet valid'],['expired','Expired'],['revoked','Revoked'],['issuers','Issuers'],['courses','Courses']].map(([k,label])=>`<div class="stat"><strong>${esc(s[k]??0)}</strong><span>${label}</span></div>`).join('');}
function renderRecords(rows){
 $('records').innerHTML=rows.length?'<table><thead><tr><th>ID</th><th>Name</th><th>Course</th><th>Issuer</th><th>Issued</th><th>Expires</th><th>Status</th><th></th></tr></thead><tbody>'+rows.map(r=>`<tr><td>${esc(r.id)}</td><td>${esc(r.name)}</td><td>${esc(r.course)}</td><td>${esc(r.issuer)}</td><td>${esc(r.issued)}</td><td>${esc(r.expires||'—')}</td><td><span class="badge ${esc(r.status)}">${esc(r.status)}</span></td><td>${r.status==='revoked'?'':'<button data-revoke="'+esc(r.id)+'">Revoke</button>'}</td></tr>`).join('')+'</tbody></table>':'<p class="note">No records found.</p>';
 document.querySelectorAll('[data-revoke]').forEach(b=>b.onclick=()=>{$('revokeId').value=b.dataset.revoke;$('revokeId').focus();});
}
function demoRows(){
 const revoked=store.get('certverify-revoked',[]),today=new Date().toISOString().slice(0,10);
 return store.get('certverify-records',[]).map(r=>({...r,status:revoked.some(id=>String(id).toUpperCase()===String(r.id).toUpperCase())?'revoked':r.issued>today?'not_yet_valid':r.expires&&r.expires<today?'expired':'valid'}));
}
async function refreshIssuer(){
 try{
  if(settings().mode==='api'){
   const [stats,list,audit]=await Promise.all([api('/api/stats',{auth:true}),api('/api/certificates?limit=25',{auth:true}),api('/api/audit?limit=15',{auth:true})]);
   renderStats(stats.stats);renderRecords(list.certificates);
   $('audit').innerHTML=audit.events.length?audit.events.map(e=>`<div><strong>${esc(e.action)}</strong> ${esc(e.certificate_id||'')}<small>${esc(e.created_at)} ${esc(e.detail||'')}</small></div>`).join(''):'<p class="note">No audit events yet.</p>';
  }else{
   const rows=demoRows();renderStats({total:rows.length,valid:rows.filter(r=>r.status==='valid').length,notYetValid:rows.filter(r=>r.status==='not_yet_valid').length,expired:rows.filter(r=>r.status==='expired').length,revoked:rows.filter(r=>r.status==='revoked').length,issuers:new Set(rows.map(r=>r.issuer)).size,courses:new Set(rows.map(r=>r.course)).size});
   renderRecords(rows);$('audit').innerHTML='<p class="note">Audit log is available in API mode. Demo records stay in this browser.</p>';
  }
 }catch(e){$('records').innerHTML='<p class="message">'+esc(e.message)+'</p>';}
}
$('refreshIssuer').onclick=refreshIssuer;
$('searchBtn').onclick=async()=>{
 try{
  if(settings().mode==='api'){const q=new URLSearchParams({q:$('searchQ').value,status:$('searchStatus').value,limit:'50'});const d=await api('/api/certificates?'+q,{auth:true});renderRecords(d.certificates);}
  else{const q=$('searchQ').value.toLowerCase(),st=$('searchStatus').value;renderRecords(demoRows().filter(r=>(!q||[r.id,r.name,r.course,r.issuer].join(' ').toLowerCase().includes(q))&&(!st||r.status===st)));}
 }catch(e){$('records').innerHTML='<p class="message">'+esc(e.message)+'</p>';}
};
$('revokeBtn').onclick=async()=>{
 const id=$('revokeId').value.trim(),reason=$('revokeReason').value.trim();if(!id)return;
 try{
  if(settings().mode==='api')await api('/api/certificates/'+encodeURIComponent(id)+'/revoke',{method:'POST',auth:true,body:JSON.stringify({reason})});
  else{const record=store.get('certverify-records',[]).find(r=>String(r.id).toUpperCase()===id.toUpperCase());const canonical=record?record.id:id;const rows=store.get('certverify-revoked',[]);if(!rows.includes(canonical))rows.push(canonical);store.set('certverify-revoked',rows);$('revokeMsg').textContent='Certificate revoked: '+canonical;refreshIssuer();return;}
  $('revokeMsg').textContent='Certificate revoked: '+id;refreshIssuer();
 }catch(e){$('revokeMsg').textContent=e.message;}
};
// Tabs: one clear section at a time, keyboard accessible, hash-friendly.
const tabNames=['issue','verify','issuer','settings'];
function showTab(name,focus=false){
 if(!tabNames.includes(name))name='issue';
 tabNames.forEach(n=>{
  const tab=$('tab-'+n),panel=$(n==='issuer'?'issuerPanel':n==='settings'?'settingsPanel':n+'Panel');
  tab.setAttribute('aria-selected',n===name?'true':'false');
  tab.tabIndex=n===name?0:-1;
  panel.hidden=n!==name;
  if(focus&&n===name)tab.focus();
 });
 if(history.replaceState)history.replaceState(null,'','#'+name);
}
document.querySelectorAll('[data-tab]').forEach(tab=>{
 tab.onclick=()=>showTab(tab.dataset.tab);
 tab.onkeydown=e=>{
  const i=tabNames.indexOf(tab.dataset.tab);let next=null;
  if(e.key==='ArrowRight')next=tabNames[(i+1)%tabNames.length];
  if(e.key==='ArrowLeft')next=tabNames[(i-1+tabNames.length)%tabNames.length];
  if(e.key==='Home')next=tabNames[0];
  if(e.key==='End')next=tabNames[tabNames.length-1];
  if(next){e.preventDefault();showTab(next,true);}
 };
});
document.querySelectorAll('[data-tab-link]').forEach(a=>a.onclick=e=>{e.preventDefault();showTab(a.dataset.tabLink);window.scrollTo({top:0,behavior:'smooth'});});
const startTab=params.get('token')||params.get('id')?'verify':location.hash.replace('#','');
showTab(tabNames.includes(startTab)?startTab:'issue');
applySettings();renderHistory();refreshIssuer();
if(params.get('token'))$('verify').click();else if(params.get('id'))$('lookup').click();
