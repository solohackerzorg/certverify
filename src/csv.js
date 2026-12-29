// Small RFC4180-style CSV parser/generator used by bulk issuing.
function parseCSV(text){
 text=String(text??'').replace(/^\ufeff/,'');
 const rows=[];let row=[],cell='',quoted=false;
 for(let i=0;i<text.length;i++){const c=text[i],n=text[i+1];
  if(quoted){if(c==='"'&&n==='"'){cell+='"';i++;}else if(c==='"')quoted=false;else cell+=c;}
  else if(c==='"')quoted=true;
  else if(c===','){row.push(cell);cell='';}
  else if(c==='\n'){row.push(cell);rows.push(row);row=[];cell='';}
  else if(c!=='\r')cell+=c;
 }
 if(cell||row.length){row.push(cell);rows.push(row);}
 const clean=rows.filter(r=>r.some(x=>String(x).trim()));
 if(!clean.length)return[];
 const headers=clean[0].map(h=>h.trim().toLowerCase().replace(/[^a-z0-9]+(.)/g,(m,c)=>c.toUpperCase()));
 return clean.slice(1).map(r=>Object.fromEntries(headers.map((h,i)=>[h,(r[i]||'').trim()])));
}
function toCSV(rows,headers){
 const esc=v=>{let s=String(v??'');if(/^[=+\-@\t\r]/.test(s))s="'"+s;return /[",\n]/.test(s)?'"'+s.replace(/"/g,'""')+'"':s;};
 return [headers.join(','),...rows.map(r=>headers.map(h=>esc(r[h])).join(','))].join('\n');
}
if(typeof module!=='undefined')module.exports={parseCSV,toCSV};
