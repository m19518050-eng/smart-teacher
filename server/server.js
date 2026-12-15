// سرور معلم هوشمند: بدون هیچ وابستگی. Node 22+  |  اجرا: node server.js
// داده‌ها در فایل data.db (SQLite). رمزها با scrypt نگه‌داری می‌شوند.
const http=require('http'),fs=require('fs'),path=require('path'),crypto=require('crypto');
const {DatabaseSync}=require('node:sqlite');
const PORT=+process.env.PORT||8080, DB=process.env.DB||path.join(__dirname,'data.db');
const WEB=process.env.WEB||path.join(__dirname,'public');
const db=new DatabaseSync(DB);
db.exec(`PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY,name TEXT UNIQUE NOT NULL,role TEXT NOT NULL,salt TEXT NOT NULL,hash TEXT NOT NULL,created INTEGER,active INTEGER DEFAULT 1);
CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY,uid INTEGER NOT NULL,exp INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS state(uid INTEGER PRIMARY KEY,json TEXT NOT NULL,upd INTEGER);
CREATE TABLE IF NOT EXISTS kv(k TEXT PRIMARY KEY,json TEXT NOT NULL,upd INTEGER);
CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY,ts INTEGER,uid INTEGER,act TEXT,info TEXT);
CREATE TABLE IF NOT EXISTS links(parent INTEGER,child INTEGER,PRIMARY KEY(parent,child));
CREATE TABLE IF NOT EXISTS attempts(id INTEGER PRIMARY KEY,uid INTEGER,ts INTEGER,subj TEXT,ok INTEGER);`);
const ROLES=['owner','manager','teacher','parent','student'];
const now=()=>Date.now();
const hashPw=(pw,salt)=>crypto.scryptSync(pw,salt,32).toString('hex');
const log=(uid,act,info='')=>db.prepare('INSERT INTO audit(ts,uid,act,info) VALUES(?,?,?,?)').run(now(),uid,act,String(info).slice(0,300));
function addUser(name,pw,role){const s=crypto.randomBytes(16).toString('hex');return db.prepare('INSERT INTO users(name,role,salt,hash,created) VALUES(?,?,?,?,?)').run(name,role,s,hashPw(pw,s),now()).lastInsertRowid;}
// اولین اجرا: مالک با رمز تصادفی ساخته می‌شود و فقط یک‌بار در کنسول چاپ می‌شود
if(!db.prepare('SELECT 1 FROM users WHERE role=?').get('owner')){const pw=process.env.OWNER_PASSWORD||crypto.randomBytes(6).toString('hex');addUser('owner',pw,'owner');console.log('حساب مالک ساخته شد. نام کاربری: owner  رمز:',pw,'(همین الان یادداشت و بعد عوض کن)');}
const fails=new Map();
function throttle(key){const f=fails.get(key)||{n:0,t:0};if(f.n>=5&&now()-f.t<60000)return false;return true;}
function failed(key){const f=fails.get(key)||{n:0,t:0};f.n=now()-f.t>60000?1:f.n+1;f.t=now();fails.set(key,f);}
const send=(res,code,obj)=>{const b=JSON.stringify(obj);res.writeHead(code,{'content-type':'application/json; charset=utf-8','cache-control':'no-store'});res.end(b);};
function body(req){return new Promise((ok,no)=>{let d='';req.on('data',c=>{d+=c;if(d.length>5e6){no(new Error('big'));req.destroy();}});req.on('end',()=>{try{ok(d?JSON.parse(d):{});}catch(e){no(e);}});});}
function auth(req){const t=(req.headers.authorization||'').replace(/^Bearer /,'');if(!t)return null;const s=db.prepare('SELECT s.uid,s.exp,u.name,u.role,u.active FROM sessions s JOIN users u ON u.id=s.uid WHERE token=?').get(t);if(!s||s.exp<now()||!s.active)return null;return {id:s.uid,name:s.name,role:s.role,token:t};}
const can=(u,...r)=>u&&r.includes(u.role);
const MANAGE=['owner','manager'];
function canSee(u,target){ // چه کسی می‌تواند وضعیت یک کاربر را ببیند
  if(u.id===target)return true;if(can(u,...MANAGE))return true;
  if(u.role==='parent')return !!db.prepare('SELECT 1 FROM links WHERE parent=? AND child=?').get(u.id,target);
  return false;}
const routes={
 'POST /api/login':async(req,res)=>{const b=await body(req);const k=String(b.name||'');if(!throttle(k))return send(res,429,{error:'تعداد تلاش زیاد است؛ یک دقیقه صبر کن'});
  const u=db.prepare('SELECT * FROM users WHERE name=? AND active=1').get(k);
  if(!u||!crypto.timingSafeEqual(Buffer.from(hashPw(String(b.password||''),u.salt),'hex'),Buffer.from(u.hash,'hex'))){failed(k);log(0,'login_fail',k);return send(res,401,{error:'نام کاربری یا رمز درست نیست'});}
  const token=crypto.randomBytes(24).toString('hex');db.prepare('INSERT INTO sessions VALUES(?,?,?)').run(token,u.id,now()+7*864e5);log(u.id,'login');send(res,200,{token,user:{id:u.id,name:u.name,role:u.role}});},
 'POST /api/logout':async(req,res,u)=>{db.prepare('DELETE FROM sessions WHERE token=?').run(u.token);send(res,200,{ok:1});},
 'GET /api/me':async(req,res,u)=>send(res,200,{id:u.id,name:u.name,role:u.role}),
 'POST /api/password':async(req,res,u)=>{const b=await body(req);const pw=String(b.password||'');if(pw.length<6)return send(res,400,{error:'رمز حداقل ۶ نویسه باشد'});const s=crypto.randomBytes(16).toString('hex');db.prepare('UPDATE users SET salt=?,hash=? WHERE id=?').run(s,hashPw(pw,s),u.id);db.prepare('DELETE FROM sessions WHERE uid=? AND token<>?').run(u.id,u.token);log(u.id,'password');send(res,200,{ok:1});},
 'GET /api/users':async(req,res,u)=>{if(!can(u,...MANAGE))return send(res,403,{error:'اجازه نداری'});send(res,200,db.prepare('SELECT id,name,role,active,created FROM users ORDER BY id').all());},
 'POST /api/users':async(req,res,u)=>{if(!can(u,...MANAGE))return send(res,403,{error:'اجازه نداری'});const b=await body(req);const name=String(b.name||'').trim(),role=String(b.role||'');
  if(!name||name.length>40||!ROLES.includes(role)||String(b.password||'').length<6)return send(res,400,{error:'نام، نقش و رمز (حداقل ۶) لازم است'});
  if(role==='owner'||(role==='manager'&&u.role!=='owner'))return send(res,403,{error:'ساختن این نقش فقط برای مالک ممکن است و مالک دوم ساخته نمی‌شود'});
  try{const id=addUser(name,String(b.password),role);log(u.id,'user_create',name+':'+role);send(res,200,{id});}catch(e){send(res,409,{error:'این نام قبلاً هست'});}},
 'POST /api/users/active':async(req,res,u)=>{if(!can(u,...MANAGE))return send(res,403,{error:'اجازه نداری'});const b=await body(req);const t=db.prepare('SELECT role FROM users WHERE id=?').get(+b.id);if(!t||t.role==='owner')return send(res,400,{error:'نامعتبر'});db.prepare('UPDATE users SET active=? WHERE id=?').run(b.active?1:0,+b.id);if(!b.active)db.prepare('DELETE FROM sessions WHERE uid=?').run(+b.id);log(u.id,'user_active',b.id+':'+b.active);send(res,200,{ok:1});},
 'POST /api/links':async(req,res,u)=>{if(!can(u,...MANAGE))return send(res,403,{error:'اجازه نداری'});const b=await body(req);const p=db.prepare('SELECT role FROM users WHERE id=?').get(+b.parent),c=db.prepare('SELECT role FROM users WHERE id=?').get(+b.child);if(!p||!c||p.role!=='parent'||c.role!=='student')return send(res,400,{error:'والد و دانش‌آموز لازم است'});db.prepare('INSERT OR IGNORE INTO links VALUES(?,?)').run(+b.parent,+b.child);log(u.id,'link',b.parent+'>'+b.child);send(res,200,{ok:1});},
 'GET /api/children':async(req,res,u)=>send(res,200,u.role==='parent'?db.prepare('SELECT u.id,u.name FROM links l JOIN users u ON u.id=l.child WHERE l.parent=?').all(u.id):[]),
 'GET /api/state':async(req,res,u,q)=>{const t=q.get('uid')?+q.get('uid'):u.id;if(!canSee(u,t))return send(res,403,{error:'اجازه نداری'});const r=db.prepare('SELECT json,upd FROM state WHERE uid=?').get(t);send(res,200,r?{state:JSON.parse(r.json),upd:r.upd}:{state:null,upd:0});},
 'PUT /api/state':async(req,res,u)=>{const b=await body(req);if(typeof b.state!=='object'||!b.state)return send(res,400,{error:'نامعتبر'});const cur=db.prepare('SELECT upd FROM state WHERE uid=?').get(u.id);if(cur&&b.base!==undefined&&b.base<cur.upd&&!b.force)return send(res,409,{error:'conflict',upd:cur.upd});const t=now();db.prepare('INSERT INTO state(uid,json,upd) VALUES(?,?,?) ON CONFLICT(uid) DO UPDATE SET json=excluded.json,upd=excluded.upd').run(u.id,JSON.stringify(b.state),t);send(res,200,{upd:t});},
 'POST /api/attempt':async(req,res,u)=>{const b=await body(req);db.prepare('INSERT INTO attempts(uid,ts,subj,ok) VALUES(?,?,?,?)').run(u.id,now(),String(b.subj||'').slice(0,60),b.ok?1:0);send(res,200,{ok:1});},
 'GET /api/report':async(req,res,u,q)=>{const t=+q.get('uid')||u.id;if(!canSee(u,t))return send(res,403,{error:'اجازه نداری'});send(res,200,db.prepare('SELECT subj,COUNT(*) n,SUM(ok) ok FROM attempts WHERE uid=? GROUP BY subj ORDER BY n DESC').all(t));},
 'GET /api/content':async(req,res,u)=>{const r=db.prepare("SELECT json,upd FROM kv WHERE k='content'").get();send(res,200,r?{content:JSON.parse(r.json),upd:r.upd}:{content:null,upd:0});},
 'PUT /api/content':async(req,res,u)=>{if(!can(u,'owner'))return send(res,403,{error:'فقط مالک'});const b=await body(req);if(typeof b.content!=='object')return send(res,400,{error:'نامعتبر'});db.prepare("INSERT INTO kv VALUES('content',?,?) ON CONFLICT(k) DO UPDATE SET json=excluded.json,upd=excluded.upd").run(JSON.stringify(b.content),now());log(u.id,'content_update');send(res,200,{ok:1});},
 'GET /api/assign':async(req,res,u)=>{const r=db.prepare("SELECT json,upd FROM kv WHERE k='assign'").get();send(res,200,r?{list:JSON.parse(r.json),upd:r.upd}:{list:null,upd:0});},
 'PUT /api/assign':async(req,res,u)=>{if(!can(u,'owner','manager','teacher'))return send(res,403,{error:'فقط معلم، مدیر یا مالک'});const b=await body(req);if(!Array.isArray(b.list)||b.list.length>500)return send(res,400,{error:'نامعتبر'});const t=now();db.prepare("INSERT INTO kv VALUES('assign',?,?) ON CONFLICT(k) DO UPDATE SET json=excluded.json,upd=excluded.upd").run(JSON.stringify(b.list),t);log(u.id,'assign_update',b.list.length);send(res,200,{upd:t});},
 'GET /api/overview':async(req,res,u)=>{if(!can(u,'owner','manager','teacher'))return send(res,403,{error:'اجازه نداری'});
  const us=db.prepare("SELECT id,name FROM users WHERE role='student' AND active=1").all();const out=[];
  for(const s of us){const a=db.prepare('SELECT COUNT(*) n,COALESCE(SUM(ok),0) ok,COALESCE(MAX(ts),0) last FROM attempts WHERE uid=?').get(s.id);if(!a.n)continue;
   const w=db.prepare('SELECT subj,COUNT(*) n,SUM(ok)*1.0/COUNT(*) r FROM attempts WHERE uid=? GROUP BY subj HAVING n>=3 ORDER BY r ASC LIMIT 1').get(s.id);
   out.push({id:s.id,name:s.name,n:a.n,ok:a.ok,last:a.last,weak:w?w.subj:null});}
  out.sort((x,y)=>y.last-x.last);send(res,200,out);},
 'GET /api/audit':async(req,res,u)=>{if(!can(u,...MANAGE))return send(res,403,{error:'اجازه نداری'});send(res,200,db.prepare('SELECT a.ts,a.act,a.info,u.name FROM audit a LEFT JOIN users u ON u.id=a.uid ORDER BY a.id DESC LIMIT 200').all());},
};
const OPEN=new Set(['POST /api/login']);
const MIME={'.html':'text/html; charset=utf-8','.js':'text/javascript','.css':'text/css','.json':'application/json','.png':'image/png','.svg':'image/svg+xml'};
const server=http.createServer(async(req,res)=>{
  try{const url=new URL(req.url,'http://x');const key=req.method+' '+url.pathname;
    res.setHeader('x-content-type-options','nosniff');
    if(url.pathname.startsWith('/api/')){const h=routes[key];if(!h)return send(res,404,{error:'یافت نشد'});let u=null;if(!OPEN.has(key)){u=auth(req);if(!u)return send(res,401,{error:'وارد نشده‌ای'});}return await h(req,res,u,url.searchParams);}
    let f=path.normalize(path.join(WEB,url.pathname==='/'?'index.html':url.pathname));if(!f.startsWith(WEB)||!fs.existsSync(f)||fs.statSync(f).isDirectory())f=path.join(WEB,'index.html');
    if(!fs.existsSync(f)){res.writeHead(404);return res.end('no web files');}
    res.writeHead(200,{'content-type':MIME[path.extname(f)]||'application/octet-stream'});fs.createReadStream(f).pipe(res);
  }catch(e){send(res,500,{error:'خطای سرور'});}});
if(require.main===module)server.listen(PORT,()=>console.log('http://localhost:'+PORT));
module.exports=server;
