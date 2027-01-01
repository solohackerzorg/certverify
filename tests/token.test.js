const assert=require('assert');
const crypto=require('crypto');
const {issueCertificate,verifyToken,validateCertificate,shortVerificationUrl,tokenVerificationUrl,qrDensity}=require('../src/token');
const {parseCSV,toCSV}=require('../src/csv');
(async()=>{
 const {token,payload}=await issueCertificate({name:'Ali Ahmed',course:'Web Development',issuer:'Example Institute',grade:'A',issued:'2026-01-01',expires:'2027-01-01'},'test-secret');
 let r=await verifyToken(token,'test-secret',{today:'2026-06-01'});assert.equal(r.valid,true);assert.equal(r.payload.expires,'2027-01-01');
 r=await verifyToken(token,'test-secret',{today:'2027-01-02'});assert.equal(r.status,'expired');
 r=await verifyToken(token,'test-secret',{today:'2026-06-01',revokedIds:[payload.id]});assert.equal(r.status,'revoked');
 r=await verifyToken(token,'wrong-secret');assert.equal(r.valid,false);
 const compact=JSON.parse(Buffer.from(token.split('.')[0],'base64url'));
 assert.equal(compact.kid,'v1');assert.equal(compact.n,'Ali Ahmed');assert.equal(compact.name,undefined);
 const rotated=await issueCertificate({name:'Sara',course:'Security',issuer:'Institute',issued:'2026-01-01'},'new-secret',{kid:'v2'});
 r=await verifyToken(rotated.token,'old-secret',{legacyKeys:{v2:'new-secret'}});assert.equal(r.valid,true);assert.equal(r.kid,'v2');
 r=await verifyToken(rotated.token,'old-secret');assert.equal(r.status,'unknown_key');assert.match(r.reason,/Unknown signing key ID "v2"/);
 const legacyPayload={v:2,id:'CV-LEGACY',name:'Old Student',course:'Old Course',issuer:'Institute',grade:'A',courseCode:'',issued:'2025-01-01',expires:''};
 const legacyBody=Buffer.from(JSON.stringify(legacyPayload)).toString('base64url');
 const legacyToken=legacyBody+'.'+crypto.createHmac('sha256','test-secret').update(legacyBody).digest('base64url');
 r=await verifyToken(legacyToken,'test-secret',{today:'2026-01-01'});assert.equal(r.valid,true);assert.equal(r.payload.kid,'v1');
 assert.equal(shortVerificationUrl('https://example.com/certverify/?token=abc#x','CV-1'),'https://example.com/certverify/?id=CV-1');
 assert.match(tokenVerificationUrl('https://example.com/certverify/','a.b','CV-1'),/token=a\.b&id=CV-1/);
 assert.equal(qrDensity('https://example.com/?id=CV-1').level,'good');
 assert.equal(qrDensity('https://example.com/?token='+'x'.repeat(300)).level,'dense');
 const tampered=Buffer.from(JSON.stringify({...compact,n:'Changed'})).toString('base64url')+'.'+token.split('.')[1];
 r=await verifyToken(tampered,'test-secret');assert.equal(r.valid,false);
 assert.throws(()=>validateCertificate({name:'A',course:'B',issuer:'C',issued:'2026-02-30'}),/real date/);
 assert.throws(()=>validateCertificate({name:'A',course:'B',issuer:'C',issued:'2026-02-01',expires:'2026-01-01'}),/Expiry/);
 const rows=parseCSV('name,course,issuer,grade\n"Ahmed, Ali","Web ""Pro""",Institute,A\nSara,Security,Institute,B');
 assert.equal(rows[0].name,'Ahmed, Ali');assert.equal(rows[0].course,'Web "Pro"');
 assert.match(toCSV(rows,['name','course']),/Ahmed, Ali/);
 console.log('All CertVerify token and CSV tests passed');
})();
// Cycle 2 regressions (appended checks run after the main suite above).
(async()=>{
 const future=await issueCertificate({name:'Future',course:'X',issuer:'Y',issued:'2099-01-01'},'s');
 assert.equal((await verifyToken(future.token,'s',{today:'2026-12-29'})).status,'not_yet_valid');
 assert.throws(()=>validateCertificate({name:'A'.repeat(121),course:'X',issuer:'Y'}),/120 characters/);
 const bom=parseCSV('\ufeffName,Course,Issuer,Course Code\nAli,Web,Inst,WEB-101');
 assert.equal(bom[0].name,'Ali');assert.equal(bom[0].courseCode,'WEB-101');
 assert.match(toCSV([{name:'=cmd'}],['name']),/'=cmd/);
 console.log('Cycle 2 CertVerify regression tests passed');
})();
// Cycle 6 regressions: camelCase CSV headers, literal quotes, formula
// injection variants, control/bidi characters, field types, custom IDs.
(async()=>{
 const camel=parseCSV('name,course,issuer,courseCode,recipientEmail\nAli,Web,Inst,WEB-101,ali@example.com');
 assert.equal(camel[0].courseCode,'WEB-101');assert.equal(camel[0].recipientEmail,'ali@example.com');
 const spaced=parseCSV('Student Name,Course,Issuer,Expiry Date\nSara,Sec,Inst,2028-01-01');
 assert.equal(spaced[0].name,'Sara');assert.equal(spaced[0].expires,'2028-01-01');
 const quoted=parseCSV('name,course,issuer\nAli "Pro Ahmed,Web,Inst\nSara,Sec,Inst');
 assert.equal(quoted.length,2);assert.equal(quoted[0].course,'Web');assert.equal(quoted[1].name,'Sara');
 assert.match(toCSV([{name:' =cmd'}],['name']),/' =cmd/);
 assert.match(toCSV([{name:'|cmd'}],['name']),/'\|cmd/);
 assert.throws(()=>validateCertificate({name:'Ali\nID: FAKE',course:'X',issuer:'Y'}),/control/);
 assert.throws(()=>validateCertificate({name:'Ali\u202Eevil',course:'X',issuer:'Y'}),/control/);
 assert.throws(()=>validateCertificate({name:{},course:'X',issuer:'Y'}),/must be text/);
 await assert.rejects(()=>issueCertificate({name:'A',course:'X',issuer:'Y',id:'../../etc'},'s'),/Certificate ID/);
 const custom=await issueCertificate({name:'A',course:'X',issuer:'Y',id:'CV-CUSTOM-1'},'s');
 assert.equal(custom.payload.id,'CV-CUSTOM-1');
 console.log('Cycle 6 CertVerify regression tests passed');
})();
// Cycle 12 regressions: strict CSV shape validation with row numbers and
// case-insensitive revoked IDs in library/demo verification.
(async()=>{
 assert.throws(()=>parseCSV('name,course,issuer\nAli,Web,Inst,Extra'),/Row 2: expected 3 columns but found 4/);
 assert.throws(()=>parseCSV('name,course,issuer\nAli,Web'),/Row 2: expected 3 columns but found 2/);
 assert.throws(()=>parseCSV('name,course,issuer\nAli,Web,Inst\n\nSara,Sec'),/Row 4: expected 3 columns but found 2/);
 assert.throws(()=>parseCSV('name,Name,course,issuer\nAli,Ali,Web,Inst'),/Duplicate CSV header "name"/);
 assert.throws(()=>parseCSV('name,course,issuer,courseCode,Course Code\nAli,Web,Inst,W1,W2'),/Duplicate CSV header "courseCode"/);
 assert.throws(()=>parseCSV('name,course,issuer\n"Ali,Web,Inst'),/Row 2: quoted cell is not closed/);
 const ok=parseCSV('name,course,issuer\n"Ahmed, Ali",Web,Inst\n\n');
 assert.equal(ok.length,1);assert.equal(ok[0].name,'Ahmed, Ali');
 const issued=await issueCertificate({name:'Case Revoke',course:'X',issuer:'Y',issued:'2026-01-01'},'s');
 const r=await verifyToken(issued.token,'s',{today:'2026-06-01',revokedIds:[issued.payload.id.toLowerCase()]});
 assert.equal(r.status,'revoked');
 console.log('Cycle 12 CertVerify token/CSV regression tests passed');
})();
// Cycle 17 regressions: space-before-quote CSV cells, carriage-return
// quoting on export, and an upper bound on verification token length.
(async()=>{
 const spacedQuote=parseCSV('name,course,issuer\n "Ali, A",Web,Inst\n\t"Sara, B",Security,Inst');
 assert.equal(spacedQuote[0].name,'Ali, A');assert.equal(spacedQuote[0].course,'Web');
 assert.equal(spacedQuote[1].name,'Sara, B');assert.equal(spacedQuote[1].course,'Security');
 const literal=parseCSV('name,course,issuer\nAli "Pro Ahmed,Web,Inst');
 assert.equal(literal[0].course,'Web');
 assert.equal(parseCSV(toCSV([{name:'a\rb'}],['name']))[0].name,'a\rb');
 const oversized=await verifyToken('a'.repeat(8193)+'.b','s');
 assert.equal(oversized.valid,false);assert.equal(oversized.status,'invalid');assert.match(oversized.reason,/too long/i);
 console.log('Cycle 17 CertVerify token/CSV regression tests passed');
})();
