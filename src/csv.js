// Small RFC4180-style CSV parser/generator used by bulk issuing.
// Header names are matched case-insensitively, so courseCode, Course Code and
// COURSE_CODE all map to the same field. A quote only opens a quoted cell at
// the very start of a cell; a quote inside an unquoted cell is literal text.
const HEADER_ALIASES={name:'name',studentname:'name',course:'course',issuer:'issuer',grade:'grade',coursecode:'courseCode',recipientemail:'recipientEmail',email:'recipientEmail',issued:'issued',issuedate:'issued',expires:'expires',expiry:'expires',expirydate:'expires',id:'id',certificateid:'id',kid:'kid'};
function normalizeHeader(h){
 const key=String(h).trim().toLowerCase().replace(/[^a-z0-9]/g,'');
 if(HEADER_ALIASES[key])return HEADER_ALIASES[key];
 return String(h).trim().toLowerCase().replace(/[^a-z0-9]+(.)/g,(m,c)=>c.toUpperCase());
}
function parseCSV(text){
 text=String(text??'').replace(/^\ufeff/,'');
 const rows=[];let row=[],cell='',quoted=false,started=false;
 const endCell=()=>{row.push(cell);cell='';started=false;};
 for(let i=0;i<text.length;i++){const c=text[i],n=text[i+1];
  if(quoted){if(c==='"'&&n==='"'){cell+='"';i++;}else if(c==='"')quoted=false;else cell+=c;}
  else if(c==='"'&&!started){quoted=true;started=true;}
  else if(c===',')endCell();
  else if(c==='\n'){endCell();rows.push(row);row=[];}
  else if(c!=='\r'){cell+=c;started=true;}
 }
 if(cell||row.length){row.push(cell);rows.push(row);}
 const clean=rows.filter(r=>r.some(x=>String(x).trim()));
 if(!clean.length)return[];
 const headers=clean[0].map(normalizeHeader);
 return clean.slice(1).map(r=>{
  const out={};
  headers.forEach((h,i)=>{const v=(r[i]||'').trim();if(h&&!(h in out&&out[h]))out[h]=v;});
  return out;
 });
}
function toCSV(rows,headers){
 const esc=v=>{let s=String(v??'');if(/^\s*[=+\-@|%]/.test(s)||/^[\t\r]/.test(s))s="'"+s;return /[",\n]/.test(s)?'"'+s.replace(/"/g,'""')+'"':s;};
 return [headers.map(esc).join(','),...rows.map(r=>headers.map(h=>esc(r[h])).join(','))].join('\n');
}
if(typeof module!=='undefined')module.exports={parseCSV,toCSV,normalizeHeader};
