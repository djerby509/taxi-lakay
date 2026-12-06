// TAXI LAKAY - taxilakay-api - index.js - KORIJE
// D1: tablo users + records SELMAN. Pa gen tablo taxi_accounts separe.
// users: id, name, email, phone, password_hash, role, status, created_at
// records: id, collection, data (JSON text), created_at

const ADMIN_EMAIL = 'taxilakay@gmail.com';
const CORS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, PUT, DELETE, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type, Authorization',
};

function isAdmin(user){
  return !!user && (user.role === 'admin' || String(user.email||'').trim().toLowerCase() === ADMIN_EMAIL);
}
function json(data, status=200){
  return new Response(JSON.stringify(data), { status, headers: { 'Content-Type':'application/json', ...CORS } });
}
function roleLabel(r){ return r==='admin'?'Admin': r==='chofe'?'Chofè':'Pasaje'; }

async function hashPw(pw){
  const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(String(pw)));
  return [...new Uint8Array(buf)].map(b=>b.toString(16).padStart(2,'0')).join('');
}
function makeToken(user){
  const payload = JSON.stringify({ id:user.id, email:user.email, role:user.role, t:Date.now() });
  return btoa(payload);
}
function parseToken(req){
  try{
    const h = req.headers.get('Authorization')||'';
    const tok = h.replace('Bearer ','').trim();
    if(!tok) return null;
    return JSON.parse(atob(tok));
  }catch(e){ return null; }
}
async function getUserFromToken(env, req){
  const p = parseToken(req);
  if(!p || !p.email) return null;
  const row = await env.DB.prepare('SELECT id,name,email,phone,role,status FROM users WHERE email=?').bind(p.email.toLowerCase()).first();
  return row || null;
}

export default {
  async fetch(req, env, ctx){
    if(req.method==='OPTIONS') return new Response(null,{status:204, headers:CORS});
    const url = new URL(req.url);
    const path = url.pathname;
    try{
      if(!env.DB) return json({ error:'D1 pa konekte. Ale nan Settings > Bindings, ajoute D1 taxi-lakay-db ak non DB.' }, 500);

      // ---------- AUTH REGISTER ----------
      if(path==='/api/auth/register' && req.method==='POST'){
        const b = await req.json().catch(()=>({}));
        const name = String(b.name||'').trim();
        const email = String(b.email||'').trim().toLowerCase();
        const phone = String(b.phone||'').trim();
        const pw = String(b.password||'');
        let role = String(b.role||'pasaje').trim().toLowerCase();
        // SEKIRITE: pa janm kreye admin nan signup piblik
        if(role!=='pasaje' && role!=='chofe') role='pasaje';
        if(!name || !email || !pw) return json({ error:'Ranpli non, imèl ak modpas.' }, 400);
        const ex = await env.DB.prepare('SELECT id FROM users WHERE email=?').bind(email).first();
        if(ex) return json({ error:'Imèl sa a deja gen kont.' }, 400);
        const id = crypto.randomUUID();
        const ph = await hashPw(pw);
        await env.DB.prepare('INSERT INTO users (id,name,email,phone,password_hash,role,status,created_at) VALUES (?,?,?,?,?,?,?,?)')
          .bind(id,name,email,phone,ph,role,'aktif', new Date().toISOString()).run();
        // kreye tou nan records pou Admin ka wè li
        await env.DB.prepare('INSERT INTO records (id,collection,data,created_at) VALUES (?,?,?,?)')
          .bind(crypto.randomUUID(),'taxi_accounts', JSON.stringify({ user_id:id, name, email, phone, role, status:'aktif' }), new Date().toISOString()).run();
        const user = { id, name, email, phone, role, status:'aktif' };
        return json({ user, token: makeToken(user) });
      }

      // ---------- AUTH LOGIN - BLOKE SI status=bloke ----------
      if(path==='/api/auth/login' && req.method==='POST'){
        const b = await req.json().catch(()=>({}));
        const email = String(b.email||'').trim().toLowerCase();
        const pw = String(b.password||'');
        const row = await env.DB.prepare('SELECT * FROM users WHERE email=?').bind(email).first();
        if(!row) return json({ error:'Imèl oswa modpas pa bon.' }, 401);
        const ph = await hashPw(pw);
        if(ph !== row.password_hash) return json({ error:'Imèl oswa modpas pa bon.' }, 401);
        // PWOBLEM 2: si bloke, refize
        if(String(row.status||'').toLowerCase()==='bloke'){
          return json({ error:'Kont ou bloke. Kontakte administrasyon an.' }, 403);
        }
        const user = { id:row.id, name:row.name, email:row.email, phone:row.phone, role:row.role, status:row.status };
        return json({ user, token: makeToken(user) });
      }

      // ---------- AUTH ME ----------
      if(path==='/api/auth/me' && req.method==='GET'){
        const u = await getUserFromToken(env, req);
        if(!u) return json({ error:'Pa konekte.' }, 401);
        if(String(u.status||'').toLowerCase()==='bloke') return json({ error:'Kont ou bloke. Kontakte administrasyon an.' }, 403);
        return json({ user: u });
      }

      // ---------- ADMIN STATS - PWOBLEM 1: konte nan records + users ----------
      if((path==='/api/admin/stats' || path==='/api/admin/dashboard') && req.method==='GET'){
        const me = await getUserFromToken(env, req);
        if(!me || !isAdmin(me)) return json({ error:'Se Admin sèlman.' }, 403);
        const cu = await env.DB.prepare('SELECT COUNT(*) as c FROM users').first();
        const cr = await env.DB.prepare("SELECT COUNT(*) as c FROM records WHERE collection='taxi_requests'").first();
        const ca = await env.DB.prepare("SELECT COUNT(*) as c FROM records WHERE collection='taxi_accounts'").first();
        const cn = await env.DB.prepare("SELECT COUNT(*) as c FROM records WHERE collection='taxi_notifications'").first();
        const crep = await env.DB.prepare("SELECT COUNT(*) as c FROM records WHERE collection='taxi_reports'").first();
        const cch = await env.DB.prepare("SELECT COUNT(*) as c FROM users WHERE role='chofe'").first();
        const cpa = await env.DB.prepare("SELECT COUNT(*) as c FROM users WHERE role='pasaje'").first();
        return json({
          total_users: cu?.c||0, total_chofe: cch?.c||0, total_pasaje: cpa?.c||0,
          total_accounts: ca?.c||0, total_requests: cr?.c||0, total_kous: cr?.c||0,
          total_notifications: cn?.c||0, total_reports: crep?.c||0
        });
      }

      // ---------- ADMIN SET STATUS - chanje users.status dirèkteman ----------
      if((path==='/api/admin/set-status' || path==='/api/admin/users/status') && req.method==='POST'){
        const me = await getUserFromToken(env, req);
        if(!me || !isAdmin(me)) return json({ error:'Se Admin sèlman.' }, 403);
        const b = await req.json().catch(()=>({}));
        const targetEmail = String(b.email||'').trim().toLowerCase();
        const targetId = String(b.user_id||b.id||'').trim();
        const status = String(b.status||'').trim().toLowerCase();
        if(!['aktif','verifye','bloke'].includes(status)) return json({ error:'Status dwe aktif, verifye oswa bloke.' }, 400);
        if(!targetEmail && !targetId) return json({ error:'Bay email oswa id itilizatè a.' }, 400);
        let r;
        if(targetEmail) r = await env.DB.prepare('UPDATE users SET status=? WHERE email=?').bind(status, targetEmail).run();
        else r = await env.DB.prepare('UPDATE users SET status=? WHERE id=?').bind(status, targetId).run();
        // sinkronize nan records tou
        try{
          const all = await env.DB.prepare("SELECT id,data FROM records WHERE collection='taxi_accounts'").all();
          for(const row of (all.results||[])){
            try{
              const d = JSON.parse(row.data||'{}');
              if((targetEmail && String(d.email||'').toLowerCase()===targetEmail) || (targetId && d.user_id===targetId)){
                d.status = status;
                await env.DB.prepare('UPDATE records SET data=? WHERE id=?').bind(JSON.stringify(d), row.id).run();
              }
            }catch(e){}
          }
        }catch(e){}
        return json({ ok:true, status });
      }

      // ---------- GENERIC ACTION API (frontend itilize sa a) ----------
      if((path==='/api/action' || path==='/api/actions') && req.method==='POST'){
        const b = await req.json().catch(()=>({}));
        const action = b.action || b.type || '';
        const me = await getUserFromToken(env, req);

        // records.list - li nan records
        if(action==='records.list' || action==='list'){
          const collection = b.collection || b.name || '';
          if(!collection) return json({ error:'Bay collection.' }, 400);
          // si collection se users, li nan users
          if(collection==='users'){
            if(!me || !isAdmin(me)) return json({ error:'Se Admin sèlman.' }, 403);
            const rows = await env.DB.prepare('SELECT id,name,email,phone,role,status,created_at FROM users ORDER BY created_at DESC').all();
            return json({ records: rows.results||[], data: rows.results||[] });
          }
          const rows = await env.DB.prepare('SELECT id,collection,data,created_at FROM records WHERE collection=? ORDER BY created_at DESC').bind(collection).all();
          const out = (rows.results||[]).map(r=>{ try{ const d=JSON.parse(r.data||'{}'); return { id:r.id, _record_id:r.id, ...d, created_at:r.created_at }; }catch(e){ return { id:r.id, created_at:r.created_at }; } });
          // si se taxi_accounts epi li vid, ranpli soti nan users pou Admin ka wè moun yo
          if(collection==='taxi_accounts' && out.length===0 && me && isAdmin(me)){
            const u = await env.DB.prepare('SELECT id,name,email,phone,role,status FROM users ORDER BY created_at DESC').all();
            return json({ records: (u.results||[]).map(x=>({ ...x, user_id:x.id })), data: (u.results||[]).map(x=>({ ...x, user_id:x.id })) });
          }
          return json({ records: out, data: out });
        }

        if(action==='records.create' || action==='create'){
          const collection = b.collection || '';
          const data = b.data || b.record || {};
          if(!collection) return json({ error:'Bay collection.' }, 400);
          const id = crypto.randomUUID();
          await env.DB.prepare('INSERT INTO records (id,collection,data,created_at) VALUES (?,?,?,?)').bind(id, collection, JSON.stringify(data), new Date().toISOString()).run();
          return json({ ok:true, id });
        }

        if(action==='records.replace' || action==='replace'){
          const collection = b.collection || '';
          const id = b.id || b.record_id || '';
          const data = b.data || b.record || {};
          if(!collection || !id) return json({ error:'Bay collection ak id.' }, 400);
          await env.DB.prepare('UPDATE records SET data=? WHERE id=? AND collection=?').bind(JSON.stringify(data), id, collection).run();
          return json({ ok:true });
        }

        // admin.set_status via action
        if(action==='admin.set_status' || action==='admin.setStatus' || action==='set_status'){
          if(!me || !isAdmin(me)) return json({ error:'Se Admin sèlman.' }, 403);
          const targetEmail = String(b.email||'').trim().toLowerCase();
          const targetId = String(b.user_id||b.id||'').trim();
          const status = String(b.status||'').trim().toLowerCase();
          if(!['aktif','verifye','bloke'].includes(status)) return json({ error:'Status pa bon.' }, 400);
          if(targetEmail) await env.DB.prepare('UPDATE users SET status=? WHERE email=?').bind(status, targetEmail).run();
          else await env.DB.prepare('UPDATE users SET status=? WHERE id=?').bind(status, targetId).run();
          // sinkronize records
          try{
            const all = await env.DB.prepare("SELECT id,data FROM records WHERE collection='taxi_accounts'").all();
            for(const row of (all.results||[])){
              try{
                const d = JSON.parse(row.data||'{}');
                if((targetEmail && String(d.email||'').toLowerCase()===targetEmail) || (targetId && d.user_id===targetId)){
                  d.status=status;
                  await env.DB.prepare('UPDATE records SET data=? WHERE id=?').bind(JSON.stringify(d), row.id).run();
                }
              }catch(e){}
            }
          }catch(e){}
          return json({ ok:true, status });
        }

        return json({ error:'Aksyon pa konnen: '+action }, 400);
      }

      return json({ error:'Wout pa jwenn: '+path }, 404);
    }catch(e){
      return json({ error:'Erè sèvè: '+String(e.message||e) }, 500);
    }
  }
};
