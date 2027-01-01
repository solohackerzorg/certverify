// Small RFC4180-style CSV parser/generator used by bulk issuing.
// Header names are matched case-insensitively, so courseCode, Course Code and
// COURSE_CODE all map to the same field. A quote only opens a quoted cell at
// the start of a cell (leading whitespace from some spreadsheet exports is
// dropped); a quote inside an unquoted cell is literal text.
const HEADER_ALIASES={name:'name',studentname:'name',course:'course',issuer:'issuer',grade:'grade',coursecode:'courseCode',recipientemail:'recipientEmail',email:'recipientEmail',issued:'issued',issuedate:'issued',expires:'expires',expiry:'expires',expirydate:'expires',id:'id',certificateid:'id',kid:'kid'};
function normalizeHeader(h){
 const key=String(h).trim().toLowerCase().replace(/[^a-z0-9]/g,'');
 if(HEADER_ALIASES[key])return HEADER_ALIASES[key];
 return String(h).trim().toLowerCase().replace(/[^a-z0-9]+(.)/g,(m,c)=>c.toUpperCase());
}
function parseCSV(text){
 text=String(text??'').replace(/^\ufeff/,'');
 const rows=[];let row=[],cell='',quoted=false,started=false,quoteRow=0;
 const endCell=()=>{row.push(cell);cell='';started=false;};
 for(let i=0;i<text.length;i++){const c=text[i],n=text[i+1];
  if(quoted){if(c==='"'&&n==='"'){cell+='"';i++;}else if(c==='"')quoted=false;else cell+=c;}
  else if(c==='"'&&(!started||!cell.trim())){quoted=true;started=true;cell='';quoteRow=rows.length+1;}
  else if(c===',')endCell();
  else if(c==='\n'){endCell();rows.push(row);row=[];}
  else if(c!=='\r'){cell+=c;started=true;}
 }
 if(quoted)throw new Error('Row '+quoteRow+': quoted cell is not closed. Add the closing quote or remove the opening quote.');
 if(cell||row.length){row.push(cell);rows.push(row);}
 // Keep original row numbers so shape errors point at the spreadsheet row,
 // even when blank lines are skipped.
 const clean=rows.map((r,i)=>({r,n:i+1})).filter(x=>x.r.some(v=>String(v).trim()));
 if(!clean.length)return[];
 const headers=clean[0].r.map(normalizeHeader);
 const seen=new Set();
 headers.forEach((h,i)=>{
  if(!h)throw new Error('Row '+clean[0].n+': header column '+(i+1)+' is empty. Give every column a header name.');
  if(seen.has(h))throw new Error('Duplicate CSV header "'+h+'" in row '+clean[0].n+'. Each column may appear only once; remove or rename the duplicate.');
  seen.add(h);
 });
 return clean.slice(1).map(({r,n})=>{
  if(r.length!==headers.length)throw new Error('Row '+n+': expected '+headers.length+' columns but found '+r.length+'. Check for an unquoted comma or a missing value in this row.');
  const out={};
  headers.forEach((h,i)=>{out[h]=(r[i]||'').trim();});
  return out;
 });
}
function toCSV(rows,headers){
 const esc=v=>{let s=String(v??'');if(/^\s*[=+\-@|%]/.test(s)||/^[\t\r]/.test(s))s="'"+s;return /[",\n\r]/.test(s)?'"'+s.replace(/"/g,'""')+'"':s;};
 return [headers.map(esc).join(','),...rows.map(r=>headers.map(h=>esc(r[h])).join(','))].join('\n');
}
if(typeof module!=='undefined')module.exports={parseCSV,toCSV,normalizeHeader};
