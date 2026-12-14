const assert=require('assert');
const {issueCertificate,verifyToken,validateCertificate}=require('../src/token');
const {parseCSV,toCSV}=require('../src/csv');
(async()=>{
 const {token,payload}=await issueCertificate({name:'Ali Ahmed',course:'Web Development',issuer:'Example Institute',grade:'A',issued:'2026-01-01',expires:'2027-01-01'},'test-secret');
 let r=await verifyToken(token,'test-secret',{today:'2026-06-01'});assert.equal(r.valid,true);assert.equal(r.payload.expires,'2027-01-01');
 r=await verifyToken(token,'test-secret',{today:'2027-01-02'});assert.equal(r.status,'expired');
 r=await verifyToken(token,'test-secret',{today:'2026-06-01',revokedIds:[payload.id]});assert.equal(r.status,'revoked');
 r=await verifyToken(token,'wrong-secret');assert.equal(r.valid,false);
 const tampered=Buffer.from(JSON.stringify({...payload,name:'Changed'})).toString('base64url')+'.'+token.split('.')[1];
 r=await verifyToken(tampered,'test-secret');assert.equal(r.valid,false);
 assert.throws(()=>validateCertificate({name:'A',course:'B',issuer:'C',issued:'2026-02-30'}),/real date/);
 assert.throws(()=>validateCertificate({name:'A',course:'B',issuer:'C',issued:'2026-02-01',expires:'2026-01-01'}),/Expiry/);
 const rows=parseCSV('name,course,issuer,grade\n"Ahmed, Ali","Web ""Pro""",Institute,A\nSara,Security,Institute,B');
 assert.equal(rows[0].name,'Ahmed, Ali');assert.equal(rows[0].course,'Web "Pro"');
 assert.match(toCSV(rows,['name','course']),/Ahmed, Ali/);
 console.log('All CertVerify token and CSV tests passed');
})();
