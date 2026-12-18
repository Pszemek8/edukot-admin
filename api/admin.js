import {createHash,timingSafeEqual,randomBytes,createDecipheriv} from 'node:crypto';
import {
  generateRegistrationOptions, verifyRegistrationResponse,
  generateAuthenticationOptions, verifyAuthenticationResponse
} from '@simplewebauthn/server';

const hash=s=>createHash('sha256').update(String(s)).digest('hex');
const send=(res,n,d)=>res.status(n).json(d);

async function redis(cmd){
  const u=process.env.UPSTASH_REDIS_REST_URL,t=process.env.UPSTASH_REDIS_REST_TOKEN;
  if(!u||!t)throw Error('Brak konfiguracji Upstash');
  const r=await fetch(u,{method:'POST',headers:{Authorization:`Bearer ${t}`,'Content-Type':'application/json'},body:JSON.stringify(cmd)});
  const j=await r.json();
  if(!r.ok||j.error)throw Error('Błąd Redis');
  return j.result;
}

const inviteKey=code=>'edukot:invite:'+hash(String(code).trim().toUpperCase());
const reqKey=id=>'edukot:request:'+hash(id);
const INVITES_SET='edukot:invites';
const PASSKEYS_KEY='edukot:admin:passkeys';
const PASSKEY_POLICY='edukot:admin:passkey-required';
const CHALLENGE_TTL=300;
function requestOrigin(req){
  const origin=String(req.headers.origin||'');
  const host=String(req.headers.host||'').split(':')[0].toLowerCase();
  let parsed;
  try{parsed=new URL(origin)}catch{throw Error('Brak prawidłowego adresu Origin')}
  if(parsed.protocol!=='https:'||parsed.hostname.toLowerCase()!==host)throw Error('Passkey działa tylko przez HTTPS na tej stronie');
  return {origin:parsed.origin,rpID:parsed.hostname};
}
async function passkeys(){
  const raw=await redis(['GET',PASSKEYS_KEY]);
  if(!raw)return [];
  try{const value=JSON.parse(raw);return Array.isArray(value)?value:[]}catch{throw Error('Dane Passkey są uszkodzone')}
}
async function saveChallenge(id,value){
  await redis(['SET','edukot:admin:passkey:challenge:'+id,JSON.stringify(value),'EX',CHALLENGE_TTL]);
}
async function takeChallenge(id,kind){
  if(!/^[a-f0-9]{48}$/.test(id))return null;
  const key='edukot:admin:passkey:challenge:'+id;
  const raw=await redis(['GET',key]);
  await redis(['DEL',key]);
  if(!raw)return null;
  const value=JSON.parse(raw);
  return value.kind===kind?value:null;
}
function newFlowId(){return randomBytes(24).toString('hex')}


const REQUESTS_SET='edukot:requests';

const clientIp=req=>String(req.headers['x-forwarded-for']||req.socket?.remoteAddress||'?').split(',')[0].trim();

async function hits(name,ip){return Number(await redis(['GET','edukot:rl:'+name+':'+hash(ip)]))||0}
async function addHit(name,ip,ttl){const k='edukot:rl:'+name+':'+hash(ip);const n=await redis(['INCR',k]);if(n===1)await redis(['EXPIRE',k,ttl])}

const DEVICE_COOKIE='edukot_admin_device';
const DEVICE_TTL=30*86400;
function readDeviceToken(req){
  const cookie=String(req.headers.cookie||'');
  const match=cookie.match(/(?:^|;\s*)edukot_admin_device=([A-Za-z0-9_-]{43})(?:;|$)/);
  return match?match[1]:'';
}
function setDeviceCookie(res,token,maxAge=DEVICE_TTL){
  res.setHeader('Set-Cookie',`${DEVICE_COOKIE}=${token}; Path=/; Max-Age=${maxAge}; HttpOnly; Secure; SameSite=Strict`);
}
function safeEqual(a,b){
  const ha=Buffer.from(hash(a));
  const hb=Buffer.from(hash(b));
  if(ha.length!==hb.length)return false;
  return timingSafeEqual(ha,hb);
}

async function adminAuth(req,res){
  const wantLogin=process.env.EDUKOT_ADMIN_LOGIN;
  const wantPass=process.env.EDUKOT_ADMIN_PASSWORD;
  if(!wantLogin||!wantPass){
    send(res,503,{error:'Brak zmiennych EDUKOT_ADMIN_LOGIN i EDUKOT_ADMIN_PASSWORD w Vercel (Settings → Environment Variables).'});
    return false;
  }
  const deviceToken=readDeviceToken(req);
  if(deviceToken){
    const trusted=await redis(['GET','edukot:admin:trusted-device:'+hash(deviceToken)]);
    if(trusted==='1'){req.adminRememberedDevice=true;return true;}
  }
  const ip=clientIp(req);
  if(await hits('admin',ip)>=8){send(res,429,{error:'Zbyt wiele błędnych prób. Spróbuj za 15 minut.'});return false}
  const gotLogin=String(req.headers['x-admin-login']||'');
  const gotPass=String(req.headers['x-admin-password']||'');
  if(!safeEqual(gotLogin,wantLogin)||!safeEqual(gotPass,wantPass)){
    await addHit('admin',ip,900);
    send(res,401,{error:'Nieprawidłowy login lub hasło'});
    return false;
  }
  return true;
}

export default async function handler(req,res){
  res.setHeader('Cache-Control','no-store');
  res.setHeader('Access-Control-Allow-Origin','*');
  res.setHeader('Access-Control-Allow-Headers','Content-Type,x-admin-login,x-admin-password');
  res.setHeader('Access-Control-Allow-Methods','GET,POST,OPTIONS');
  if(req.method==='OPTIONS')return res.status(204).end();

  try{
    let body=req.body||{};
    if(typeof body==='string'){try{body=JSON.parse(body)}catch{body={}}}
    const action=body.action||req.query?.action||'';

    if(req.method==='POST'&&action==='verify'){
      if(!await adminAuth(req,res))return;
      return send(res,200,{ok:true,rememberedDevice:!!req.adminRememberedDevice,hasTeacherPin:!!process.env.EDUKOT_TEACHER_PIN,hasRedis:!!(process.env.UPSTASH_REDIS_REST_URL&&process.env.UPSTASH_REDIS_REST_TOKEN)});
    }

    if(!await adminAuth(req,res))return;

    if(action==='passkey-policy'&&req.method==='GET'){return send(res,200,{required:(await redis(['GET',PASSKEY_POLICY]))==='1'});}
    if(action==='passkey-policy-set'&&req.method==='POST'){await redis(['SET',PASSKEY_POLICY,body.required?'1':'0']);return send(res,200,{ok:true,required:!!body.required});}
    if(action==='passkey-status'&&req.method==='GET'){
      const list=await passkeys();
      return send(res,200,{registered:list.length>0});
    }
    if(action==='passkey-register-options'&&req.method==='POST'){
      const {origin,rpID}=requestOrigin(req);
      const list=await passkeys();
      if(list.length)return send(res,409,{error:'Passkey jest już skonfigurowany. Usuń go przed dodaniem nowego.'});
      const options=await generateRegistrationOptions({
        rpName:'EduKot Admin',rpID,
        userID:new Uint8Array(createHash('sha256').update('edukot-admin-account').digest()),
        userName:'administrator-edukot',userDisplayName:'Administrator EduKota',
        attestationType:'none',
        authenticatorSelection:{residentKey:'preferred',userVerification:'required'}
      });
      const flowId=newFlowId();
      await saveChallenge(flowId,{kind:'register',challenge:options.challenge,origin,rpID});
      return send(res,200,{flowId,options});
    }
    if(action==='passkey-register-verify'&&req.method==='POST'){
      const saved=await takeChallenge(String(body.flowId||''),'register');
      if(!saved)return send(res,400,{error:'Rejestracja wygasła. Spróbuj ponownie.'});
      const verification=await verifyRegistrationResponse({
        response:body.response,expectedChallenge:saved.challenge,
        expectedOrigin:saved.origin,expectedRPID:saved.rpID,requireUserVerification:true
      });
      if(!verification.verified||!verification.registrationInfo)return send(res,400,{error:'Nie udało się potwierdzić Passkey.'});
      const credential=verification.registrationInfo.credential;
      const list=await passkeys();
      if(list.some(item=>item.id===credential.id))return send(res,409,{error:'Ten Passkey jest już dodany.'});
      list.push({id:credential.id,publicKey:Buffer.from(credential.publicKey).toString('base64url'),counter:credential.counter,transports:credential.transports||[]});
      await redis(['SET',PASSKEYS_KEY,JSON.stringify(list)]);
      return send(res,200,{ok:true});
    }
    if(action==='passkey-login-options'&&req.method==='POST'){
      const {origin,rpID}=requestOrigin(req);
      const list=await passkeys();
      if(!list.length)return send(res,404,{error:'Nie skonfigurowano Passkey.'});
      const options=await generateAuthenticationOptions({
        rpID,allowCredentials:list.map(item=>({id:item.id,transports:item.transports||[]})),
        userVerification:'required'
      });
      const flowId=newFlowId();
      await saveChallenge(flowId,{kind:'login',challenge:options.challenge,origin,rpID});
      return send(res,200,{flowId,options});
    }
    if(action==='passkey-login-verify'&&req.method==='POST'){
      const saved=await takeChallenge(String(body.flowId||''),'login');
      if(!saved)return send(res,400,{error:'Logowanie Passkey wygasło. Spróbuj ponownie.'});
      const list=await passkeys();
      const stored=list.find(item=>item.id===String(body.response?.id||''));
      if(!stored)return send(res,401,{error:'Nie rozpoznano tego Passkey.'});
      const verification=await verifyAuthenticationResponse({
        response:body.response,expectedChallenge:saved.challenge,
        expectedOrigin:saved.origin,expectedRPID:saved.rpID,
        credential:{id:stored.id,publicKey:new Uint8Array(Buffer.from(stored.publicKey,'base64url')),counter:stored.counter,transports:stored.transports||[]},
        requireUserVerification:true
      });
      if(!verification.verified)return send(res,401,{error:'Nie udało się potwierdzić Passkey.'});
      stored.counter=verification.authenticationInfo.newCounter;
      await redis(['SET',PASSKEYS_KEY,JSON.stringify(list)]);
      let rememberedDevice=false;
      if(body.rememberDevice===true&&(await redis(['GET',PASSKEY_POLICY]))==='1'){
        const token=randomBytes(32).toString('base64url');
        await redis(['SET','edukot:admin:trusted-device:'+hash(token),'1','EX',DEVICE_TTL]);
        setDeviceCookie(res,token);
        rememberedDevice=true;
      }
      return send(res,200,{ok:true,rememberedDevice});
    }
    if(action==='device-forget'&&req.method==='POST'){
      const token=readDeviceToken(req);
      if(token)await redis(['DEL','edukot:admin:trusted-device:'+hash(token)]);
      setDeviceCookie(res,'',0);
      return send(res,200,{ok:true});
    }
    if(action==='passkey-remove'&&req.method==='POST'){
      await redis(['DEL',PASSKEYS_KEY]);
      let cursor='0';
      do{
        const result=await redis(['SCAN',cursor,'MATCH','edukot:admin:trusted-device:*','COUNT',100]);
        cursor=String(result?.[0]??'0');
        const keys=Array.isArray(result?.[1])?result[1]:[];
        for(let i=0;i<keys.length;i+=100)await redis(['DEL',...keys.slice(i,i+100)]);
      }while(cursor!=='0');
      return send(res,200,{ok:true});
    }
    // Kody synchronizacji dziennika nauczyciela (oddzielone od kodów rodziców).
    const teacherSyncKey=code=>'dziennik-kotow:sync:'+hash('dziennik-kotow:'+String(code).trim());
    if(action==='teacher-sync-list'&&req.method==='GET'){
      const redisToken=process.env.UPSTASH_REDIS_REST_TOKEN;
      if(!redisToken)return send(res,503,{error:'Brak konfiguracji Upstash'});
      const encryptionKey=createHash('sha256').update('edukot-sync-code:'+redisToken).digest();
      function decryptSyncCode(value){
        try{
          const [iv,tag,data]=String(value||'').split('.');
          if(!iv||!tag||!data)return null;
          const decipher=createDecipheriv('aes-256-gcm',encryptionKey,Buffer.from(iv,'base64url'));
          decipher.setAuthTag(Buffer.from(tag,'base64url'));
          return Buffer.concat([decipher.update(Buffer.from(data,'base64url')),decipher.final()]).toString('utf8');
        }catch{return null}
      }
      let cursor='0',items=[];
      do{
        const result=await redis(['SCAN',cursor,'MATCH','dziennik-kotow:sync:*','COUNT',100]);
        cursor=String(result?.[0]??'0');
        const keys=(Array.isArray(result?.[1])?result[1]:[]).filter(key=>/^[a-f0-9]{64}$/.test(String(key).slice('dziennik-kotow:sync:'.length)));
        for(const key of keys){
          const id=key.slice('dziennik-kotow:sync:'.length);
          const encrypted=await redis(['GET','dziennik-kotow:sync-code:'+id]);
          items.push({id,code:decryptSyncCode(encrypted)});
        }
      }while(cursor!=='0');
      return send(res,200,{items});
    }
    if(action==='teacher-sync-delete-hash'&&req.method==='POST'){const syncHash=String(body.hash||'');if(!/^[a-f0-9]{64}$/.test(syncHash))return send(res,400,{error:'Nieprawidłowy identyfikator'});await redis(['SADD','dziennik-kotow:sync:revoked',syncHash]);await redis(['DEL','dziennik-kotow:sync:'+syncHash,'dziennik-kotow:sync-code:'+syncHash]);return send(res,200,{ok:true});}
    if(action==='teacher-sync-delete'&&req.method==='POST'){
      const code=String(body.code||'').trim();
      if(code.length<4||code.length>100)return send(res,400,{error:'Kod musi mieć od 4 do 100 znaków.'});
      const syncHash=hash('dziennik-kotow:'+code);
      await redis(['SADD','dziennik-kotow:sync:revoked',syncHash]);
      await redis(['DEL','dziennik-kotow:sync:'+syncHash]);
      return send(res,200,{ok:true});
    }
    if(action==='teacher-sync-delete-all'&&req.method==='POST'){
      let cursor='0',removed=0;
      do{
        const result=await redis(['SCAN',cursor,'MATCH','dziennik-kotow:sync:*','COUNT',100]);
        cursor=String(result?.[0]??'0');
        const keys=(Array.isArray(result?.[1])?result[1]:[]).filter(key=>/^[a-f0-9]{64}$/.test(String(key).slice('dziennik-kotow:sync:'.length)));
        if(keys.length){
          for(const key of keys){
            const syncHash=String(key).slice('dziennik-kotow:sync:'.length);
            if(/^[a-f0-9]{64}$/.test(syncHash)){
              await redis(['SADD','dziennik-kotow:sync:revoked',syncHash]);
              await redis(['DEL','dziennik-kotow:sync-code:'+syncHash]);
            }
          }
          for(let i=0;i<keys.length;i+=100){
            const batch=keys.slice(i,i+100);
            removed+=Number(await redis(['DEL',...batch]))||0;
          }
        }
      }while(cursor!=='0');
      return send(res,200,{ok:true,removed});
    }

    if(action==='maintenance-status'&&req.method==='GET'){
      const raw=await redis(['GET','edukot:maintenance']);
      let state={enabled:false,message:''};
      if(raw){try{state=Object.assign(state,JSON.parse(raw))}catch{}}
      return send(res,200,{enabled:!!state.enabled,emoji:String(state.emoji||'🛠️'),title:String(state.title||'Przerwa techniczna'),message:String(state.message||''),footer:String(state.footer||'Spróbuj ponownie za chwilę. 🐾')});
    }
    if(action==='maintenance-set'&&req.method==='POST'){
      const enabled=body.enabled===true||body.enabled==='true'||body.enabled===1||body.enabled==='1';
      const emoji=String(body.emoji||'🛠️').slice(0,12);
      const title=String(body.title||'Przerwa techniczna').slice(0,100);
      const message=String(body.message||'Przepraszamy, naprawiamy błędy. Aplikacja może chwilowo nie działać.').slice(0,500);
      const footer=String(body.footer||'').slice(0,160);
      const state={enabled,emoji,title,message,footer,updatedAt:Date.now()};
      await redis(['SET','edukot:maintenance',JSON.stringify(state)]);
      return send(res,200,{ok:true,...state});
    }

    // Podsumowanie
    if(req.method==='GET'&&action==='summary'){
      const invMembers=await redis(['SMEMBERS',INVITES_SET])||[];
      const reqMembers=await redis(['SMEMBERS',REQUESTS_SET])||[];
      let activeInvites=0,instant=0,pending=0;
      for(const m of invMembers){
        const code=m.includes(':')?m.split(':').slice(1).join(':'):m;
        const raw=await redis(['GET',inviteKey(code)]);
        if(!raw){await redis(['SREM',INVITES_SET,m]);continue}
        const inv=JSON.parse(raw);
        if(inv.active)activeInvites++;
        if(inv.autoApprove)instant++;
      }
      for(const m of reqMembers){
        const id=m.split(':')[1];
        const raw=id&&await redis(['GET',reqKey(id)]);
        if(!raw){await redis(['SREM',REQUESTS_SET,m]);continue}
        const q=JSON.parse(raw);
        if(q.status==='pending')pending++;
        else await redis(['SREM',REQUESTS_SET,m]);
      }
      return send(res,200,{
        invitesTotal:invMembers.length,
        invitesActive:activeInvites,
        invitesInstant:instant,
        requestsPending:pending,
        hasTeacherPin:!!process.env.EDUKOT_TEACHER_PIN,
        hasRedis:true
      });
    }

    // Lista kodów zaproszeń
    if(req.method==='GET'&&action==='invites'){
      const members=await redis(['SMEMBERS',INVITES_SET])||[];
      const list=[];
      for(const m of members){
        const code=m.includes(':')?m.split(':').slice(1).join(':'):m;
        const raw=await redis(['GET',inviteKey(code)]);
        if(!raw){await redis(['SREM',INVITES_SET,m]);continue}
        const inv=JSON.parse(raw);
        list.push({
          code:inv.code||code,
          childId:inv.childId||'',
          childName:inv.childName||'',
          active:!!inv.active,
          autoApprove:!!inv.autoApprove,
          createdAt:inv.createdAt||0
        });
      }
      list.sort((a,b)=>b.createdAt-a.createdAt);
      return send(res,200,{invites:list});
    }

    // Lista oczekujących próśb
    if(req.method==='GET'&&action==='requests'){
      const members=await redis(['SMEMBERS',REQUESTS_SET])||[];
      const list=[];
      for(const m of members){
        const id=m.split(':')[1];
        const raw=id&&await redis(['GET',reqKey(id)]);
        if(!raw){await redis(['SREM',REQUESTS_SET,m]);continue}
        const q=JSON.parse(raw);
        if(q.status!=='pending'){await redis(['SREM',REQUESTS_SET,m]);continue}
        list.push({
          id:q.id,
          inviteCode:q.inviteCode,
          parentName:q.parentName,
          contact:q.contact||'',
          childName:q.childName||'',
          createdAt:q.createdAt||0
        });
      }
      list.sort((a,b)=>a.createdAt-b.createdAt);
      return send(res,200,{requests:list});
    }

    // Znajdź jeden kod (szczegóły)
    if(req.method==='POST'&&action==='find-invite'){
      const code=String(body.code||'').trim().toUpperCase();
      if(code.length<3)return send(res,400,{error:'Podaj kod (min. 3 znaki)'});
      const raw=await redis(['GET',inviteKey(code)]);
      if(!raw)return send(res,404,{error:'Nie znaleziono kodu: '+code});
      const inv=JSON.parse(raw);
      return send(res,200,{
        invite:{
          code:inv.code||code,
          childId:inv.childId||'',
          childName:inv.childName||'',
          active:!!inv.active,
          autoApprove:!!inv.autoApprove,
          createdAt:inv.createdAt||0
        }
      });
    }

    // Włącz / wyłącz kod
    if(req.method==='POST'&&action==='toggle-invite'){
      const code=String(body.code||'').trim().toUpperCase();
      if(code.length<4)return send(res,400,{error:'Podaj kod'});
      const raw=await redis(['GET',inviteKey(code)]);
      if(!raw)return send(res,404,{error:'Nie znaleziono kodu'});
      const inv=JSON.parse(raw);
      if(body.active===false||body.active==='false'||body.active===0||body.active==='0')inv.active=false;
      else if(body.active===true||body.active==='true'||body.active===1||body.active==='1')inv.active=true;
      else inv.active=!inv.active;
      await redis(['SET',inviteKey(code),JSON.stringify(inv),'EX',180*86400]);
      return send(res,200,{ok:true,code,active:inv.active});
    }

    // Usuń kod z listy (i dezaktywuj)
    if(req.method==='POST'&&action==='delete-invite'){
      const code=String(body.code||'').trim().toUpperCase();
      if(code.length<4)return send(res,400,{error:'Podaj kod'});
      const raw=await redis(['GET',inviteKey(code)]);
      if(raw){
        const inv=JSON.parse(raw);
        inv.active=false;
        await redis(['SET',inviteKey(code),JSON.stringify(inv),'EX',86400]);
      }
      await redis(['SREM',INVITES_SET,hash(code)+':'+code]);
      return send(res,200,{ok:true});
    }

    // Usuń kod całkowicie (klucz + lista)
    if(req.method==='POST'&&action==='purge-invite'){
      const code=String(body.code||'').trim().toUpperCase();
      if(code.length<3)return send(res,400,{error:'Podaj kod'});
      await redis(['DEL',inviteKey(code)]);
      await redis(['SREM',INVITES_SET,hash(code)+':'+code]);
      return send(res,200,{ok:true,code});
    }

    // Wyłącz wszystkie kody
    if(req.method==='POST'&&action==='deactivate-all-invites'){
      const members=await redis(['SMEMBERS',INVITES_SET])||[];
      let n=0;
      for(const m of members){
        const code=m.includes(':')?m.split(':').slice(1).join(':'):m;
        const raw=await redis(['GET',inviteKey(code)]);
        if(!raw){await redis(['SREM',INVITES_SET,m]);continue}
        const inv=JSON.parse(raw);
        if(inv.active){
          inv.active=false;
          await redis(['SET',inviteKey(code),JSON.stringify(inv),'EX',180*86400]);
          n++;
        }
      }
      return send(res,200,{ok:true,deactivated:n});
    }

    // Usuń wszystkie kody z listy (i wyłącz)
    if(req.method==='POST'&&action==='delete-all-invites'){
      const members=await redis(['SMEMBERS',INVITES_SET])||[];
      let n=0;
      for(const m of members){
        const code=m.includes(':')?m.split(':').slice(1).join(':'):m;
        const raw=await redis(['GET',inviteKey(code)]);
        if(raw){
          const inv=JSON.parse(raw);
          inv.active=false;
          await redis(['SET',inviteKey(code),JSON.stringify(inv),'EX',86400]);
        }
        await redis(['SREM',INVITES_SET,m]);
        n++;
      }
      return send(res,200,{ok:true,removed:n});
    }

    // Odrzuć jedną prośbę
    if(req.method==='POST'&&action==='reject-request'){
      const id=String(body.requestId||'');
      const raw=await redis(['GET',reqKey(id)]);
      if(!raw)return send(res,404,{error:'Nie znaleziono prośby'});
      const q=JSON.parse(raw);
      q.status='rejected';
      await redis(['SET',reqKey(id),JSON.stringify(q),'EX',7*86400]);
      await redis(['SREM',REQUESTS_SET,hash(id)+':'+id]);
      return send(res,200,{ok:true});
    }

    // Usuń wszystkie oczekujące prośby
    if(req.method==='POST'&&action==='clear-all-requests'){
      const members=await redis(['SMEMBERS',REQUESTS_SET])||[];
      let n=0;
      for(const m of members){
        const id=m.split(':')[1];
        if(!id){await redis(['SREM',REQUESTS_SET,m]);continue}
        const raw=await redis(['GET',reqKey(id)]);
        if(raw){
          const q=JSON.parse(raw);
          q.status='rejected';
          await redis(['SET',reqKey(id),JSON.stringify(q),'EX',7*86400]);
        }
        await redis(['SREM',REQUESTS_SET,m]);
        n++;
      }
      return send(res,200,{ok:true,cleared:n});
    }

    return send(res,405,{error:'Niedozwolona metoda lub akcja'});
  }catch(e){
    return send(res,500,{error:e.message||'Błąd serwera'});
  }
}
