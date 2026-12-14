const assert=require('assert');const {issueCertificate,verifyToken}=require('../src/token');
(async()=>{
 const {token,payload}=await issueCertificate({name:'Ali Ahmed',course:'Web Development',issuer:'Example Institute',grade:'A'},'test-secret');
 let r=await verifyToken(token,'test-secret');assert.strictEqual(r.valid,true);assert.strictEqual(r.payload.name,'Ali Ahmed');
 r=await verifyToken(token,'wrong-secret');assert.strictEqual(r.valid,false);
 const parts=token.split('.');const tampered=Buffer.from(JSON.stringify({...payload,name:'Changed Name'})).toString('base64url')+'.'+parts[1];
 r=await verifyToken(tampered,'test-secret');assert.strictEqual(r.valid,false);
 console.log('All CertVerify tests passed');
})();
