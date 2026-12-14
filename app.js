const $=id=>document.getElementById(id);let last=null;
$('issued').value=new Date().toISOString().slice(0,10);
const params=new URLSearchParams(location.search);if(params.get('token'))$('tokenIn').value=params.get('token');
$('issue').onclick=async()=>{
 const data={name:$('name').value,course:$('course').value,issuer:$('issuer').value,grade:$('grade').value,issued:$('issued').value};
 last=await issueCertificate(data,$('secret').value);
 $('issuedBox').hidden=false;$('tokenOut').value=last.token;$('tokenIn').value=last.token;
 $('qr').innerHTML='';new QRCode($('qr'),{text:location.origin+location.pathname+'?token='+encodeURIComponent(last.token),width:220,height:220});
};
$('copyToken').onclick=async()=>{await navigator.clipboard.writeText($('tokenOut').value);alert('Token copied.');};
$('downloadCert').onclick=()=>{if(!last)return;const text=`Certificate record\nID: ${last.payload.id}\nName: ${last.payload.name}\nCourse: ${last.payload.course}\nIssuer: ${last.payload.issuer}\nIssued: ${last.payload.issued}\nGrade: ${last.payload.grade}\nToken: ${last.token}`;const a=document.createElement('a');a.href=URL.createObjectURL(new Blob([text],{type:'text/plain'}));a.download='certificate-record.txt';a.click();};
$('verify').onclick=async()=>{
 const r=await verifyToken($('tokenIn').value,$('verifySecret').value);const box=$('result');box.hidden=false;box.className=r.valid?'':'bad';
 box.innerHTML=r.valid?`<h3>Certificate verified</h3><p><strong>${r.payload.name}</strong><br>${r.payload.course}<br>Issued by ${r.payload.issuer} on ${r.payload.issued}<br>Grade: ${r.payload.grade||'Not stated'}<br>Certificate ID: ${r.payload.id}</p>`:`<h3>Verification failed</h3><p>${r.reason}</p>`;
};
