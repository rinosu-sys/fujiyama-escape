import { createClient } from 'npm:@supabase/supabase-js@2';

// FUJIYAMA ESCAPE API — Supabase Edge Functions edition
// Browser code only receives the publishable key. The secret key stays here.

const COOKIE_TTL = 60 * 60 * 24 * 14;
const BUCKET = 'trip-photos';
const MEMBER_NAMES = ['はるき','あおし','むさし','ゆうま','おおた','しょうた','ふくおか','こうすけ','りんたろう'];
const USERNAMES = ['haruki','aoshi','musashi','yuma','ota','shota','hukuoka','kosuke','rintaro'];
const DEFAULT_MISSIONS = [
  '会話の中に「最高の休日」という言葉を自然に入れる。',
  '誰かの写真を1枚撮ってあげる。',
  'みんなでゲームを始めるきっかけをつくる。',
  '誰かのいいところを1つ、言葉にして伝える。',
  '集合写真を撮る流れを自然につくる。',
  '旅行中に、誰かからおすすめの曲を聞き出す。',
  '食事のときに乾杯を提案する。',
  '会話の中で富士山の話題をさりげなく出す。',
  'みんなが笑える小さな話題をひとつ提供する。'
];
const DEFAULT_CONTENT = {
  tripDate: '',
  schedule: [
    {day:'DAY 01',time:'',title:'集合・出発',detail:'集合場所と出発時刻は決まり次第更新。'},
    {day:'DAY 01',time:'',title:'山中湖に到着',detail:'チェックイン・部屋でひと休み。'},
    {day:'DAY 01',time:'',title:'BBQ & FREE TIME',detail:'みんなで食事。ゲームや温泉も楽しもう。'},
    {day:'DAY 02',time:'',title:'朝の山中湖',detail:'朝食・写真撮影など。'},
    {day:'DAY 02',time:'',title:'チェックアウト・帰路',detail:'忘れ物を確認して出発。'}
  ],
  budget: [{label:'宿泊費',amount:0},{label:'交通費',amount:0},{label:'食費・BBQ',amount:0},{label:'その他',amount:0}],
  accessNote: '集合場所・出発時刻・移動方法は、決まり次第ここにまとめよう。',
  missionBank: DEFAULT_MISSIONS
};

const CORS_HEADERS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'authorization, x-client-info, apikey, content-type',
  'Access-Control-Allow-Methods': 'POST, OPTIONS',
  'Access-Control-Max-Age': '86400',
  'Cache-Control': 'no-store',
  'X-Content-Type-Options': 'nosniff'
};
const encoder = new TextEncoder();
const decoder = new TextDecoder();

function json(data: unknown, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { ...CORS_HEADERS, 'Content-Type': 'application/json; charset=utf-8' }
  });
}
function fail(message: string, status = 400) { return json({ok:false,error:message}, status); }
function env(name: string) { return Deno.env.get(name) || ''; }

function bytesToBase64Url(bytes: Uint8Array) {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
  return btoa(binary).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
}
function base64UrlToBytes(value: string) {
  const normalized = value.replace(/-/g,'+').replace(/_/g,'/');
  const padded = normalized + '='.repeat((4 - normalized.length % 4) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}
function randomHex(byteCount: number) {
  const bytes = crypto.getRandomValues(new Uint8Array(byteCount));
  return [...bytes].map(x => x.toString(16).padStart(2,'0')).join('');
}
function safeEqual(a: unknown, b: unknown) {
  const x = encoder.encode(String(a ?? ''));
  const y = encoder.encode(String(b ?? ''));
  let diff = x.length ^ y.length;
  const n = Math.max(x.length, y.length);
  for (let i = 0; i < n; i++) diff |= (x[i % (x.length || 1)] || 0) ^ (y[i % (y.length || 1)] || 0);
  return diff === 0;
}

function getSupabase() {
  const url = env('SUPABASE_URL');
  let secretKey = '';
  try {
    const keyMap = JSON.parse(env('SUPABASE_SECRET_KEYS') || '{}');
    secretKey = keyMap.default || Object.values(keyMap)[0] || '';
  } catch { /* use legacy key if present */ }
  if (!secretKey) secretKey = env('SUPABASE_SERVICE_ROLE_KEY');
  if (!url || !secretKey) throw new Error('Supabase URLまたはサーバー用Secret keyがEdge Functionにありません。');
  return createClient(url, secretKey, {
    auth: { persistSession:false, autoRefreshToken:false, detectSessionInUrl:false }
  });
}

async function derivePasswordHash(password: string, saltBytes?: Uint8Array) {
  const salt = saltBytes || crypto.getRandomValues(new Uint8Array(16));
  const material = await crypto.subtle.importKey('raw', encoder.encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({name:'PBKDF2',hash:'SHA-256',salt,iterations:310000}, material, 256);
  return `pbkdf2$310000$${bytesToBase64Url(salt)}$${bytesToBase64Url(new Uint8Array(bits))}`;
}
async function passwordMatches(password: string, stored: string) {
  try {
    const [scheme, iterationText, saltText, hashText] = String(stored).split('$');
    if (scheme !== 'pbkdf2' || !saltText || !hashText) return false;
    const iterations = Number(iterationText);
    if (!Number.isInteger(iterations) || iterations < 100000 || iterations > 1000000) return false;
    const actual = await derivePasswordHash(password, base64UrlToBytes(saltText));
    return safeEqual(actual.split('$').slice(3).join('$'), hashText);
  } catch { return false; }
}

async function signSession(payload: string) {
  const secret = env('SESSION_SECRET');
  if (secret.length < 32) throw new Error('SESSION_SECRETは32文字以上で設定してください。');
  const key = await crypto.subtle.importKey('raw', encoder.encode(secret), {name:'HMAC',hash:'SHA-256'}, false, ['sign']);
  const signature = await crypto.subtle.sign('HMAC', key, encoder.encode(payload));
  return bytesToBase64Url(new Uint8Array(signature));
}
async function verifySessionSignature(payload: string, signature: string) {
  const secret = env('SESSION_SECRET');
  if (secret.length < 32) throw new Error('SESSION_SECRETは32文字以上で設定してください。');
  const key = await crypto.subtle.importKey('raw', encoder.encode(secret), {name:'HMAC',hash:'SHA-256'}, false, ['verify']);
  return await crypto.subtle.verify('HMAC', key, base64UrlToBytes(signature), encoder.encode(payload));
}
async function createToken(memberNo: number, version: number) {
  const payload = bytesToBase64Url(encoder.encode(JSON.stringify({sub:memberNo,ver:version,exp:Math.floor(Date.now()/1000)+COOKIE_TTL})));
  return `${payload}.${await signSession(payload)}`;
}

async function readSession(req: Request, db: any, allowPasswordChange = false) {
  const auth = req.headers.get('authorization') || '';
  const token = auth.startsWith('Bearer ') ? auth.slice(7) : '';
  const [payload, signature] = token.split('.');
  if (!payload || !signature) throw Object.assign(new Error('ログインしてください。'), {status:401});
  let valid = false;
  try { valid = await verifySessionSignature(payload, signature); } catch { valid = false; }
  if (!valid) throw Object.assign(new Error('ログイン状態を確認できません。もう一度ログインしてください。'), {status:401});
  let claims: any;
  try { claims = JSON.parse(decoder.decode(base64UrlToBytes(payload))); }
  catch { throw Object.assign(new Error('ログイン状態が無効です。'), {status:401}); }
  if (!claims.sub || claims.exp < Math.floor(Date.now()/1000)) throw Object.assign(new Error('ログインの有効期限が切れました。もう一度ログインしてください。'), {status:401});
  const {data:account,error} = await db.from('member_accounts').select('*').eq('member_no',claims.sub).maybeSingle();
  if (error || !account || account.token_version !== claims.ver) throw Object.assign(new Error('ログイン状態が無効です。もう一度ログインしてください。'), {status:401});
  if (account.must_change_password && !allowPasswordChange) throw Object.assign(new Error('利用を始める前に、初回パスワードを変更してください。'), {status:403});
  return account;
}
async function requireAdmin(req: Request, db: any, body: any) {
  const account = await readSession(req,db);
  if (!account.is_admin) throw Object.assign(new Error('この操作は管理者のみ利用できます。'), {status:403});
  const adminPassword = env('ADMIN_PASSWORD');
  if (!adminPassword || !safeEqual(body.code,adminPassword)) throw Object.assign(new Error('管理パスワードが違います。'), {status:403});
  return account;
}
function shuffle<T>(items: T[]): T[] {
  const out = [...items];
  for (let i=out.length-1;i>0;i--) {
    const j = crypto.getRandomValues(new Uint32Array(1))[0] % (i+1);
    [out[i],out[j]] = [out[j],out[i]];
  }
  return out;
}
function normalizeProfile(row: any) {
  return {id:row.member_no,name:row.display_name,nickname:row.nickname||'',bio:row.bio||'',favorite:row.favorite||'',lookingForward:row.looking_forward||'',avatarPath:row.avatar_path||'',avatar:''};
}
async function signedUrl(db: any, path: string) {
  if (!path) return '';
  const {data,error} = await db.storage.from(BUCKET).createSignedUrl(path,60*60);
  if (error) return '';
  return data?.signedUrl || '';
}
async function loadSharedState(db: any) {
  const [profilesRes,contentRes,galleryRes] = await Promise.all([
    db.from('profiles').select('member_no,display_name,nickname,bio,favorite,looking_forward,avatar_path').order('member_no'),
    db.from('site_content').select('content').eq('id','main').maybeSingle(),
    db.from('gallery').select('id,member_no,path,caption,created_at').order('created_at',{ascending:false}).limit(120)
  ]);
  if (profilesRes.error) throw profilesRes.error;
  if (contentRes.error) throw contentRes.error;
  if (galleryRes.error) throw galleryRes.error;
  const rows = profilesRes.data || [];
  const photos = galleryRes.data || [];
  const paths = [...new Set([...rows.map((x: any)=>x.avatar_path),...photos.map((x: any)=>x.path)].filter(Boolean))];
  let urlMap = new Map<string,string>();
  if (paths.length) {
    const {data:signed,error:signedErr} = await db.storage.from(BUCKET).createSignedUrls(paths,60*60);
    if (!signedErr) urlMap = new Map((signed||[]).map((x: any)=>[x.path,x.signedUrl]));
  }
  const profiles = rows.map((row: any)=>({...normalizeProfile(row),avatar:urlMap.get(row.avatar_path)||''}));
  const gallery = photos.map((row: any)=>({id:row.id,by:row.member_no,path:row.path,caption:row.caption,addedAt:row.created_at,url:urlMap.get(row.path)||''}));
  return {content:contentRes.data?.content||DEFAULT_CONTENT,members:profiles,gallery};
}
async function uploadDataUrl(db: any, memberNo: number, dataUrl: string, folder: string) {
  if (typeof dataUrl !== 'string' || !dataUrl.startsWith('data:image/')) throw new Error('画像データの形式が正しくありません。');
  const match = dataUrl.match(/^data:image\/(jpeg|jpg|png|webp);base64,([A-Za-z0-9+/=]+)$/);
  if (!match) throw new Error('JPEG・PNG・WebP画像を選んでください。');
  const binary = atob(match[2]);
  const bytes = new Uint8Array(binary.length);
  for (let i=0;i<binary.length;i++) bytes[i] = binary.charCodeAt(i);
  if (bytes.length > 7*1024*1024) throw new Error('画像は7MB以下にしてください。');
  const ext = match[1] === 'jpg' ? 'jpeg' : match[1];
  const path = `${memberNo}/${folder}/${Date.now()}-${randomHex(5)}.${ext === 'jpeg' ? 'jpg' : ext}`;
  const {error} = await db.storage.from(BUCKET).upload(path,bytes,{contentType:`image/${ext}`,upsert:false});
  if (error) throw error;
  return path;
}

Deno.serve(async (req: Request) => {
  if (req.method === 'OPTIONS') return new Response('ok',{headers:CORS_HEADERS});
  if (req.method !== 'POST') return fail('POSTのみ対応しています。',405);
  let body: any;
  try { body = await req.json(); }
  catch { return fail('送信データを読み取れません。'); }
  const action = String(body.action || '');

  try {
    const db = getSupabase();
    if (action === 'health') return json({ok:true,service:'FUJIYAMA ESCAPE API'});

    if (action === 'bootstrap') {
      const supplied = String(body.secret || '');
      const expected = env('BOOTSTRAP_SECRET');
      if (expected.length < 24 || !safeEqual(supplied,expected)) return fail('初期設定コードが違います。',403);
      const {data:done,error:doneErr} = await db.from('app_settings').select('value').eq('key','bootstrap_complete').maybeSingle();
      if (doneErr) throw doneErr;
      if (done?.value?.complete) return fail('初期設定はすでに完了しています。',409);
      const accounts = body.accounts;
      if (!Array.isArray(accounts) || accounts.length !== 9) return fail('9人分のアカウントJSONを確認してください。',400);
      const byNo = [...accounts].sort((a:any,b:any)=>Number(a.member_no)-Number(b.member_no));
      for (let i=0;i<9;i++) {
        const a = byNo[i];
        if (Number(a.member_no)!==i+1 || String(a.username)!==USERNAMES[i] || !a.password || String(a.password).length<4) return fail(`メンバー${i+1}の初期設定を確認してください。`,400);
      }
      const content = {...DEFAULT_CONTENT};
      const {error:contentErr} = await db.from('site_content').upsert({id:'main',content,updated_at:new Date().toISOString()});
      if (contentErr) throw contentErr;
      for (const a of byNo) {
        const passwordHash = await derivePasswordHash(String(a.password));
        const {error:accountErr} = await db.from('member_accounts').upsert({
          member_no:Number(a.member_no),username:String(a.username),password_hash:passwordHash,
          is_admin:String(a.username)===(env('ADMIN_USERNAME')||'rintaro'),must_change_password:true,token_version:1,updated_at:new Date().toISOString()
        });
        if (accountErr) throw accountErr;
        const {error:profileErr} = await db.from('profiles').upsert({member_no:Number(a.member_no),display_name:String(a.display_name||MEMBER_NAMES[Number(a.member_no)-1]),nickname:'',bio:'',favorite:'',looking_forward:'',avatar_path:'',updated_at:new Date().toISOString()});
        if (profileErr) throw profileErr;
      }
      const {error:settingErr} = await db.from('app_settings').upsert({key:'bootstrap_complete',value:{complete:true,completed_at:new Date().toISOString()}});
      if (settingErr) throw settingErr;
      return json({ok:true,message:'9人分のアカウントと共有データベースを初期化しました。初期パスワードは初回ログイン時に変更が必要です。'});
    }

    if (action === 'login') {
      const username = String(body.username||'').toLowerCase();
      const password = String(body.password||'');
      if (!USERNAMES.includes(username)||!password) return fail('メンバー名またはパスワードを確認してください。',401);
      const {data:throttle,error:throttleErr} = await db.from('login_throttles').select('*').eq('username',username).maybeSingle();
      if (throttleErr) throw throttleErr;
      if (throttle?.blocked_until && new Date(throttle.blocked_until).getTime()>Date.now()) return fail('ログイン試行が多いため、一時的に制限しています。15分ほど待ってから試してください。',429);
      const {data:account,error} = await db.from('member_accounts').select('*').eq('username',username).maybeSingle();
      if (error) throw error;
      if (!account || !(await passwordMatches(password,account.password_hash))) {
        const stillBlocked = throttle?.blocked_until && new Date(throttle.blocked_until).getTime()<=Date.now();
        const failures = stillBlocked ? 1 : (throttle?.failures||0)+1;
        await db.from('login_throttles').upsert({username,failures,blocked_until:failures>=5?new Date(Date.now()+15*60*1000).toISOString():null,updated_at:new Date().toISOString()});
        return fail('メンバー名またはパスワードが違います。',401);
      }
      await db.from('login_throttles').delete().eq('username',username);
      const {data:profile,error:profileErr} = await db.from('profiles').select('member_no,display_name,nickname,bio,favorite,looking_forward,avatar_path').eq('member_no',account.member_no).single();
      if (profileErr) throw profileErr;
      return json({ok:true,token:await createToken(account.member_no,account.token_version),mustChangePassword:account.must_change_password,isAdmin:account.is_admin,profile:normalizeProfile(profile)});
    }

    if (action === 'me') {
      const account = await readSession(req,db,true);
      const {data:profile,error} = await db.from('profiles').select('member_no,display_name,nickname,bio,favorite,looking_forward,avatar_path').eq('member_no',account.member_no).single();
      if (error) throw error;
      return json({ok:true,mustChangePassword:account.must_change_password,isAdmin:account.is_admin,profile:normalizeProfile(profile)});
    }

    if (action === 'change_password') {
      const account = await readSession(req,db,true);
      const currentPassword = String(body.currentPassword||'');
      const newPassword = String(body.newPassword||'');
      if (!(await passwordMatches(currentPassword,account.password_hash))) return fail('現在のパスワードが違います。',401);
      if (newPassword.length<10) return fail('新しいパスワードは10文字以上にしてください。',400);
      if (newPassword===currentPassword) return fail('現在とは別のパスワードを設定してください。',400);
      const newHash = await derivePasswordHash(newPassword);
      const version = Number(account.token_version||1)+1;
      const {error} = await db.from('member_accounts').update({password_hash:newHash,must_change_password:false,token_version:version,updated_at:new Date().toISOString()}).eq('member_no',account.member_no);
      if (error) throw error;
      return json({ok:true,token:await createToken(account.member_no,version),message:'パスワードを更新しました。'});
    }

    if (action === 'get_state') {
      const state = await loadSharedState(db);
      return json({ok:true,...state});
    }

    if (action === 'profile_update') {
      const account = await readSession(req,db);
      const fields = body.profile||{};
      const patch: any = {
        nickname:String(fields.nickname||'').slice(0,24),bio:String(fields.bio||'').slice(0,160),
        favorite:String(fields.favorite||'').slice(0,90),looking_forward:String(fields.lookingForward||'').slice(0,90),updated_at:new Date().toISOString()
      };
      if (fields.avatarData) patch.avatar_path = await uploadDataUrl(db,account.member_no,fields.avatarData,'avatar');
      const {error} = await db.from('profiles').update(patch).eq('member_no',account.member_no);
      if (error) throw error;
      const {data:profile,error:readErr} = await db.from('profiles').select('member_no,display_name,nickname,bio,favorite,looking_forward,avatar_path').eq('member_no',account.member_no).single();
      if (readErr) throw readErr;
      return json({ok:true,profile:{...normalizeProfile(profile),avatar:await signedUrl(db,profile.avatar_path)}});
    }

    if (action === 'gallery_upload') {
      const account = await readSession(req,db);
      const files = Array.isArray(body.files)?body.files.slice(0,6):[];
      if (!files.length) return fail('写真を選んでください。');
      for (const item of files) {
        const path = await uploadDataUrl(db,account.member_no,item.data,'gallery');
        const {error} = await db.from('gallery').insert({member_no:account.member_no,path,caption:String(item.caption||'旅の写真').slice(0,80)});
        if (error) throw error;
      }
      const shared = await loadSharedState(db);
      return json({ok:true,gallery:shared.gallery});
    }

    if (action === 'mission_get') {
      const account = await readSession(req,db);
      const {data:mine,error} = await db.from('mission_assignments').select('member_no,target_member_no,task,issued_at').eq('member_no',account.member_no).maybeSingle();
      if (error) throw error;
      if (!mine) return json({ok:true,mission:null});
      const {data:targetTask,error:targetErr} = await db.from('mission_assignments').select('member_no,task').eq('member_no',mine.target_member_no).maybeSingle();
      if (targetErr) throw targetErr;
      const {data:targetProfile,error:targetProfileErr} = await db.from('profiles').select('display_name,nickname').eq('member_no',mine.target_member_no).single();
      if (targetProfileErr) throw targetProfileErr;
      return json({ok:true,mission:{task:mine.task,targetMemberNo:mine.target_member_no,targetName:targetProfile.nickname||targetProfile.display_name,targetTask:targetTask?.task||''}});
    }

    if (action === 'admin_verify') {
      await requireAdmin(req,db,body);
      return json({ok:true,message:'管理者として確認しました。'});
    }

    if (action === 'admin_save') {
      await requireAdmin(req,db,body);
      const content = body.content||{};
      const missionBank = Array.isArray(content.missionBank)?content.missionBank.map((x:any)=>String(x).trim()).filter(Boolean):[];
      if (missionBank.length<9) return fail('ミッション候補は9個以上必要です。');
      const safeContent = {
        tripDate:String(content.tripDate||''),
        schedule:Array.isArray(content.schedule)?content.schedule.slice(0,80).map((x:any)=>({day:String(x.day||''),time:String(x.time||''),title:String(x.title||''),detail:String(x.detail||'')})):[],
        budget:Array.isArray(content.budget)?content.budget.slice(0,30).map((x:any)=>({label:String(x.label||'項目').slice(0,40),amount:Math.max(0,Number(x.amount)||0)})):[],
        accessNote:String(content.accessNote||'').slice(0,5000),missionBank:missionBank.slice(0,200)
      };
      const {error:contentErr} = await db.from('site_content').upsert({id:'main',content:safeContent,updated_at:new Date().toISOString()});
      if (contentErr) throw contentErr;
      const names = Array.isArray(body.names)?body.names:[];
      for (const row of names) {
        const memberNo = Number(row.id);
        if (memberNo<1||memberNo>9) continue;
        const {error} = await db.from('profiles').update({display_name:String(row.name||MEMBER_NAMES[memberNo-1]).slice(0,24),updated_at:new Date().toISOString()}).eq('member_no',memberNo);
        if (error) throw error;
      }
      return json({ok:true,message:'共有コンテンツを更新しました。'});
    }

    if (action === 'mission_issue' || action === 'mission_reset') {
      await requireAdmin(req,db,body);
      if (action==='mission_reset') {
        const {error} = await db.from('mission_assignments').delete().gte('member_no',1);
        if (error) throw error;
        return json({ok:true,message:'ミッション配布をリセットしました。'});
      }
      const {data:profiles,error:profilesErr} = await db.from('profiles').select('member_no').order('member_no');
      if (profilesErr) throw profilesErr;
      if ((profiles||[]).length!==9) return fail('メンバー9人の初期登録が完了していません。',409);
      const {data:site,error:siteErr} = await db.from('site_content').select('content').eq('id','main').single();
      if (siteErr) throw siteErr;
      const uniqueTasks = [...new Set((site.content?.missionBank||DEFAULT_MISSIONS).map((x:any)=>String(x).trim()).filter(Boolean))];
      const tasks = shuffle(uniqueTasks).slice(0,9);
      if (tasks.length<9) return fail('ミッション候補が9個未満です。');
      const people = shuffle(profiles.map((x:any)=>x.member_no));
      const issuedAt = new Date().toISOString();
      const rows = people.map((memberNo:number,i:number)=>({member_no:memberNo,target_member_no:people[(i+1)%people.length],task:tasks[i],issued_at:issuedAt}));
      const {error:clearErr} = await db.from('mission_assignments').delete().gte('member_no',1);
      if (clearErr) throw clearErr;
      const {error:insertErr} = await db.from('mission_assignments').insert(rows);
      if (insertErr) throw insertErr;
      return json({ok:true,message:'9人それぞれに秘密のミッションを配布しました。'});
    }

    if (action === 'gallery_delete') {
      await requireAdmin(req,db,body);
      const id = String(body.id||'');
      const {data:item,error:findErr} = await db.from('gallery').select('path').eq('id',id).single();
      if (findErr) throw findErr;
      const {error:storageErr} = await db.storage.from(BUCKET).remove([item.path]);
      if (storageErr) throw storageErr;
      const {error} = await db.from('gallery').delete().eq('id',id);
      if (error) throw error;
      return json({ok:true});
    }

    return fail('不明な操作です。',404);
  } catch (error: any) {
    const status = Number(error?.status)||500;
    console.error('FUJIYAMA API error:',error?.message||error);
    return fail(status>=500?'サーバーでエラーが発生しました。Supabase Edge Functionsとデータベースの設定を確認してください。':error.message,status);
  }
});
