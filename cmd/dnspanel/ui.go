package main

const indexHTML = `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>dnspanel — DNSTT + Slipstream + SSH</title>
<style>
:root{--bg:#0f1419;--card:#1a222c;--fg:#e6edf3;--mut:#8b98a5;--acc:#2f81f7;--ok:#3fb950;--bad:#f85149;--warn:#d29922;--bd:#30363d}
*{box-sizing:border-box}body{margin:0;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:var(--bg);color:var(--fg)}
header{padding:14px 18px;border-bottom:1px solid var(--bd);display:flex;flex-wrap:wrap;gap:10px;align-items:center}
header h1{font-size:18px;margin:0}header .sub{color:var(--mut);font-size:13px}
nav{display:flex;flex-wrap:wrap;gap:6px;padding:10px 18px 0}
nav button{background:var(--card);color:var(--fg);border:1px solid var(--bd);border-radius:8px;padding:8px 14px;cursor:pointer}
nav button.on{background:var(--acc);border-color:var(--acc);color:#fff}
main{padding:16px 18px;max-width:980px;margin:0 auto}
.card{background:var(--card);border:1px solid var(--bd);border-radius:12px;padding:16px;margin-bottom:14px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:12px}
label{display:block;font-size:13px;color:var(--mut);margin:10px 0 4px}
input,select,textarea{width:100%;background:var(--bg);color:var(--fg);border:1px solid var(--bd);border-radius:8px;padding:9px;font-size:14px}
button.act{background:var(--acc);color:#fff;border:0;border-radius:8px;padding:9px 16px;cursor:pointer;margin:6px 6px 0 0}
button.ghost{background:transparent;color:var(--fg);border:1px solid var(--bd);border-radius:8px;padding:7px 12px;cursor:pointer;margin:4px 4px 0 0}
button.small{padding:4px 10px;font-size:12px}
.mono{font-family:ui-monospace,Consolas,monospace;font-size:12.5px;word-break:break-all}
.row{display:flex;gap:8px;align-items:flex-start;margin:6px 0}.row .mono{flex:1;background:var(--bg);border:1px solid var(--bd);border-radius:8px;padding:8px}
table{width:100%;border-collapse:collapse;font-size:13px}td,th{border-bottom:1px solid var(--bd);padding:7px;text-align:left;word-break:break-all}
.pill{display:inline-block;padding:2px 9px;border-radius:99px;font-size:12px;border:1px solid var(--bd)}
.ok{color:var(--ok)}.bad{color:var(--bad)}.warn{color:var(--warn)}.mut{color:var(--mut)}
pre{background:var(--bg);border:1px solid var(--bd);border-radius:8px;padding:10px;overflow:auto;font-size:12px;max-height:420px;white-space:pre-wrap;word-break:break-all}
#login{max-width:380px;margin:12vh auto;padding:0 16px}
.hidden{display:none}h2{font-size:16px;margin:4px 0 10px}h3{font-size:14px;margin:16px 0 6px}
.note{font-size:13px;color:var(--mut);line-height:1.5}
.banner{border-color:var(--warn)}td input{min-width:100px}.flex{display:flex;gap:6px;align-items:center}.flex input{flex:1}
</style></head><body>
<div id="login" class="hidden"><div class="card">
<h2>dnspanel login</h2>
<label>Panel password</label><input id="pw" type="password" autocomplete="current-password">
<button class="act" onclick="login()">Login</button><p id="loginErr" class="bad"></p>
<p class="note">Self-signed HTTPS: your browser warning is expected. Verify the cert fingerprint printed by the installer / <span class="mono">dnspanel status</span>.</p>
</div></div>

<div id="app" class="hidden">
<header><h1>dnspanel</h1><span class="sub">DNSTT + Slipstream on one UDP/53, plus SSH</span>
<span style="flex:1"></span><button class="ghost small" onclick="logout()">Logout</button></header>
<nav id="tabs"></nav>
<main>
<section id="tab-dashboard"></section>
<section id="tab-setup" class="hidden"></section>
<section id="tab-dns" class="hidden"></section>
<section id="tab-output" class="hidden"></section>
<section id="tab-ssh" class="hidden"></section>
<section id="tab-test" class="hidden"></section>
<section id="tab-logs" class="hidden"></section>
</main></div>

<script>
let csrf=localStorage.getItem('csrf')||'';
const $=id=>document.getElementById(id);
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
async function api(path,opts={}){opts.headers={'Content-Type':'application/json','X-CSRF':csrf,...(opts.headers||{})};
 const r=await fetch(path,opts);const t=await r.text();let j;try{j=JSON.parse(t)}catch{j={error:t}}
 if(r.status===401){showLogin()} if(!r.ok)throw new Error(j.error||r.status);return j}
function showLogin(){$('login').classList.remove('hidden');$('app').classList.add('hidden')}
async function login(){try{const j=await api('/api/login',{method:'POST',body:JSON.stringify({password:$('pw').value})});
 csrf=j.csrf;localStorage.setItem('csrf',csrf);start()}catch(e){$('loginErr').textContent=e.message}}
async function logout(){await api('/api/logout',{method:'POST'});localStorage.removeItem('csrf');showLogin()}
$('pw').addEventListener('keydown',e=>{if(e.key==='Enter')login()});

const tabs=['dashboard','setup','dns','output','ssh','test','logs'];
const titles={dashboard:'Dashboard',setup:'Setup',dns:'DNS Records',output:'Output / Links',ssh:'SSH',test:'Test',logs:'Logs'};
function buildTabs(){$('tabs').innerHTML=tabs.map(t=>'<button id="btn-'+t+'" onclick="show(\''+t+'\')">'+titles[t]+'</button>').join('')}
async function show(t){tabs.forEach(x=>{$('tab-'+x).classList.toggle('hidden',x!==t);$('btn-'+x).classList.toggle('on',x===t)});
 if(t==='dashboard')loadDash();if(t==='setup')loadSetup();if(t==='dns')loadDNS();if(t==='output')loadOutput();if(t==='ssh')loadSSH();if(t==='logs')loadLogs();if(t==='test')loadTest()}
function copyBtn(text){return '<button class="ghost small" onclick="navigator.clipboard.writeText(this.dataset.v);this.textContent=\'Copied\'" data-v="'+esc(text)+'">Copy</button>'}

let updInfo=null,updPolling=false;
const updActive=st=>['downloading','verifying','installing','restarting'].includes(st);
async function loadDash(){const s=await api('/api/status');
 const up=s.update||{},us=s.updateStatus||{};
 updInfo={current:s.version||'',latest:up.latest||''};
 let h='';
 if(up.available){h+='<div class="card banner"><h2>Update available: '+esc(s.version)+' → '+esc(up.latest)+'</h2>'+
  '<p class="note">A newer dnspanel release is available.'+(up.checkedAt?' Checked '+esc(up.checkedAt)+'.':'')+'</p><div id="updBox">'+
  '<button class="act" onclick="installUpdate()">Update now</button>'+
  (/^https:\/\//.test(up.releaseUrl||'')?' <a href="'+esc(up.releaseUrl)+'" target="_blank" rel="noopener"><button class="ghost">Release notes</button></a>':'')+
  '</div><p class="note">Updating restarts the panel and tunnels; this page reconnects automatically (you may need to log in again). Config, keys and accounts are preserved.</p></div>'}
 else if(updActive(us.state)){h+='<div class="card banner"><h2>Update in progress</h2><div id="updBox"><p class="note">'+
  esc(us.state)+'… '+esc(us.detail||'')+'</p></div></div>'}
 else if(us.state==='failed'){h+='<div class="card banner"><h2 class="warn">Last update failed</h2><p class="note">'+
  esc(us.from||'')+(us.to?' → '+esc(us.to):'')+(us.detail?' — '+esc(us.detail):'')+'</p>'+
  '<button class="ghost" onclick="checkUpdate()">Check for updates</button></div>'}
 h+='<div class="card"><h2>Status</h2><p class="note">Version '+esc(s.version)+' · panel uptime '+esc(s.uptime)+
 ' · public IP '+(esc(s.publicIp)||'<span class="warn">not set</span>')+' · configured: '+(s.configured?'<span class="ok">yes</span>':'<span class="warn">no — fill Setup</span>')+'</p>';
 h+='<p class="note">Updates: '+(up.available?'<span class="warn">'+esc(up.latest)+' available</span>':
  up.error?'<span class="warn">check failed: '+esc(up.error)+'</span>':'up to date')+
  (up.checkedAt?' · checked '+esc(up.checkedAt):'')+
  ' <button class="ghost small" onclick="checkUpdate()">Check now</button></p>';
 h+='<table><tr><th>Service</th><th>State</th><th>Uptime</th><th>Restarts</th><th>Error</th><th>Actions</th></tr>';
 for(const v of s.services||[]){h+='<tr><td>'+esc(v.name)+'</td><td>'+(v.running?'<span class="pill ok">running</span>':'<span class="pill bad">stopped</span>')+
 '</td><td>'+esc(v.uptime||'-')+'</td><td>'+esc(v.restarts)+'</td><td class="bad">'+esc(v.lastErr||'')+'</td><td>'+
 (v.name!=='panel'?'<button class="ghost small" onclick="svc(\''+esc(v.name)+'\',\'restart\')">Restart</button><button class="ghost small" onclick="svc(\''+esc(v.name)+'\',\''+(v.running?'stop':'start')+'\')">'+(v.running?'Stop':'Start')+'</button>':'')+'</td></tr>'}
 h+='</table>';
 if(s.demux)h+='<p class="note">Demux queries — DNSTT: '+esc(s.demux.dnsttQueries)+' (answered '+esc(s.demux.dnsttResponses)+') · Slipstream: '+esc(s.demux.slipQueries)+' (answered '+esc(s.demux.slipResponses)+') · unknown suffix: '+esc(s.demux.unknown)+'</p>';
 if(s.socks)h+='<p class="note">SOCKS connections: '+esc(s.socks.connections)+' · active '+esc(s.socks.active)+' · bytes '+esc(s.socks.bytes)+' · auth failures '+esc(s.socks.authFailures)+'</p>';
 h+='<p class="note">SSH listen <span class="mono">'+esc(s.sshListen||'-')+'</span> · host key <span class="mono">'+esc(s.sshHostKeyFingerprint||'-')+'</span></p>';
 if(s.ssh)h+='<p class="note">SSH connections: '+esc(s.ssh.connections)+' · active '+esc(s.ssh.active)+' · auth ok '+esc(s.ssh.authOk)+
  ' · auth failures '+esc(s.ssh.authFailures)+' · channels '+esc(s.ssh.channels)+' · bytes '+esc(s.ssh.bytes)+'</p>';
 h+='<p class="note">Panel cert SHA-256: <span class="mono">'+esc(s.panelCertSha256)+'</span></p></div>';
 $('tab-dashboard').innerHTML=h;
 if(updActive(us.state))pollUpdate(us.to||up.latest||'')}
async function svc(name,action){await api('/api/service',{method:'POST',body:JSON.stringify({name,action})});setTimeout(loadDash,800)}
async function checkUpdate(){try{await api('/api/update',{method:'POST',body:JSON.stringify({action:'check'})})}catch(e){alert(e.message)}loadDash()}
async function installUpdate(){const from=updInfo?updInfo.current:'',to=updInfo?updInfo.latest:'';
 if(!confirm('Update dnspanel from '+from+' to '+to+'?\n\nThe panel and tunnels will restart. This page reconnects automatically; you may need to log in again.'))return;
 const box=$('updBox');if(box)box.innerHTML='<p class="note">Requesting update '+esc(from)+' → '+esc(to)+'…</p>';
 try{const j=await api('/api/update',{method:'POST',body:JSON.stringify({action:'install'})});
  if(box&&j.note)box.innerHTML='<p class="note">'+esc(j.note)+'</p>';
 }catch(e){/* panel may already be restarting; polling below handles it */}
 pollUpdate(to)}
async function pollUpdate(target){if(updPolling)return;updPolling=true;
 const norm=v=>String(v||'').replace(/^v/,'');target=norm(target);
 let sawDown=false,sawActive=false,tries=0;
 const setBox=html=>{const b=$('updBox');if(b)b.innerHTML=html};
 const tick=async()=>{tries++;
  try{
   const ctl=new AbortController();const timer=setTimeout(()=>ctl.abort(),4000);
   const r=await fetch('/api/update',{headers:{'X-CSRF':csrf},signal:ctl.signal});clearTimeout(timer);
   if(r.status===401){updPolling=false;setBox('<p class="ok">Panel is back (new session) — reloading…</p>');
    setTimeout(()=>location.reload(),1200);return}
   if(!r.ok)throw new Error('HTTP '+r.status);
   const j=await r.json(),st=j.status||{};let ver=j.current||'';
   try{const rs=await fetch('/api/status',{headers:{'X-CSRF':csrf}});
    if(rs.ok){const sj=await rs.json();ver=sj.version||ver}}catch(e){}
   if(updActive(st.state))sawActive=true;
   setBox('<p class="note">Updating… state: <b>'+esc(st.state||'waiting')+'</b>'+
    (st.from||st.to?' ('+esc(st.from||ver)+' → '+esc(st.to||target)+')':'')+
    (st.detail?' — '+esc(st.detail):'')+'<br>Panel version now: '+esc(ver)+'</p>');
   const stale=(st.state==='done'||st.state==='failed')&&!sawActive&&tries<=3&&target&&st.to&&norm(st.to)!==target;
   if(!stale&&(st.state==='done'||(sawDown&&target&&norm(ver)===target))){
    updPolling=false;setBox('<p class="ok">Update complete ('+esc(ver)+') — reloading…</p>');
    setTimeout(()=>location.reload(),1500);return}
   if(!stale&&st.state==='failed'){updPolling=false;
    setBox('<p class="bad">Update failed: '+esc(st.detail||'unknown error')+'</p>'+
    '<button class="ghost" onclick="loadDash()">Refresh dashboard</button>');return}
  }catch(e){sawDown=true;
   setBox('<p class="note">Panel restarting / unreachable — retrying automatically… (try '+esc(tries)+')</p>')}
  if(tries>=120){updPolling=false;
   setBox('<p class="warn">Still not back after ~5 minutes. Check <span class="mono">systemctl status dnspanel</span> on the server, then reload this page.</p>');return}
  setTimeout(tick,2500)};
 tick()}

let cfg=null;
function field(label,id,val,type='text'){return '<label>'+label+'</label><input id="f-'+id+'" type="'+type+'" value="'+esc(val??'')+'">'}
function check(label,id,val){return '<label><input style="width:auto" type="checkbox" id="f-'+id+'" '+(val?'checked':'')+'> '+label+'</label>'}
async function loadSetup(){cfg=await api('/api/config');
 $('tab-setup').innerHTML='<div class="card"><h2>Setup</h2><p class="note">Use a <b>separate cheap domain</b> for tunnels, not your main website domain. Saving restarts the tunnel services. Links change if domains/keys/credentials change.</p><div class="grid"><div>'+
 field('Base domain (e.g. example.com)','baseDomain',cfg.baseDomain)+
 field('DNSTT domain','dnsttDomain',cfg.dnsttDomain)+field('Slipstream domain','slipDomain',cfg.slipDomain)+
 field('DNSTT NS hostname','dnsttNsHost',cfg.dnsttNsHost)+field('Slipstream NS hostname','slipNsHost',cfg.slipNsHost)+
 field('Server public IP','publicIp',cfg.publicIp)+field('Remark / profile name','remark',cfg.remark)+
 check('Enable DNSTT','enableDnstt',cfg.enableDnstt)+check('Enable Slipstream','enableSlip',cfg.enableSlip)+
 '</div><div>'+
 field('UDP resolvers, comma separated host:port','resolvers',(cfg.resolvers||[]).join(','))+
 field('DoH resolvers, comma separated','dohResolvers',(cfg.dohResolvers||[]).join(','))+
 field('DoT resolvers, comma separated host:port','dotResolvers',(cfg.dotResolvers||[]).join(','))+
 field('DNSTT MTU','mtu',cfg.mtu,'number')+
 '<label>Slipstream congestion control</label><select id="f-congestion"><option '+(cfg.congestion==='bbr'?'selected':'')+'>bbr</option><option '+(cfg.congestion==='dcubic'?'selected':'')+'>dcubic</option></select>'+
 field('Slipstream keep-alive ms','keepAliveMs',cfg.keepAliveMs,'number')+
 '<label>Unknown DNS suffix</label><select id="f-unknownSuffix"><option '+(cfg.unknownSuffix==='refused'?'selected':'')+'>refused</option><option '+(cfg.unknownSuffix==='drop'?'selected':'')+'>drop</option></select>'+
 '</div><div>'+
 check('SOCKS auth (strongly recommended)','socksAuth',cfg.socksAuth)+
 field('SOCKS username','socksUser',cfg.socksUser)+field('SOCKS password','socksPass',cfg.socksPass)+
 field('DNS demux listen','dnsListen',cfg.dnsListen)+field('DNSTT backend','dnsttBackend',cfg.dnsttBackend)+
 field('Slipstream backend','slipBackend',cfg.slipBackend)+field('SOCKS listen (loopback)','socksListen',cfg.socksListen)+
 field('Panel listen','panelListen',cfg.panelListen)+check('Panel HTTPS (self-signed)','panelTls',cfg.panelTls)+
 check('Allow plain-HTTP panel on public bind (unsafe)','allowInsecurePanel',cfg.allowInsecurePanel)+
 '</div><div>'+
 '<h3>SSH tunnel server</h3>'+
 check('Enable SSH server','sshEnabled',cfg.sshEnabled)+
 field('SSH listen','sshListen',cfg.sshListen)+
 '<p class="note">Presets: <button class="ghost small" onclick="document.getElementById(\'f-sshListen\').value=\'0.0.0.0:2222\'">2222</button>'+
 '<button class="ghost small" onclick="document.getElementById(\'f-sshListen\').value=\'0.0.0.0:443\'">443</button>'+
 '<button class="ghost small" onclick="document.getElementById(\'f-sshListen\').value=\'0.0.0.0:22\'">22</button><br>'+
 '2222 is the default. 443 looks like HTTPS and 22 is the standard SSH port — both must be free (22 usually conflicts with the system sshd). Manage accounts in the SSH tab.</p>'+
 check('Allow remote forwarding (-R)','sshAllowRemoteForward',cfg.sshAllowRemoteForward)+
 '<label>DNSTT/Slipstream tunnel backend</label><select id="f-tunnelBackend">'+
 '<option value="socks" '+(cfg.tunnelBackend!=='ssh'?'selected':'')+'>SOCKS (default)</option>'+
 '<option value="ssh" '+(cfg.tunnelBackend==='ssh'?'selected':'')+'>SSH server (SSH inside DNS tunnel)</option></select>'+
 '<h3>Self-update</h3>'+
 check('Check for updates automatically','updateAutoCheck',cfg.updateAutoCheck)+
 check('Install updates automatically','updateAutoInstall',cfg.updateAutoInstall)+
 '<label>Update channel</label><select id="f-updateChannel">'+
 '<option value="stable" '+(cfg.updateChannel!=='prerelease'?'selected':'')+'>stable</option>'+
 '<option value="prerelease" '+(cfg.updateChannel==='prerelease'?'selected':'')+'>prerelease</option></select>'+
 '</div></div><button class="act" onclick="saveSetup()">Save & restart tunnels</button><span id="setupMsg"></span>'+
 '<h3>Regenerate (old links stop working)</h3>'+
 '<button class="ghost" onclick="regen(\'dnstt-key\')">New DNSTT keypair</button>'+
 '<button class="ghost" onclick="regen(\'slipstream-cert\')">New Slipstream cert</button>'+
 '<button class="ghost" onclick="regen(\'socks-creds\')">New SOCKS credentials</button>'+
 '<h3>Change panel password</h3>'+field('Current password','curPw','','password')+field('New password (min 8)','newPw','','password')+
 '<button class="act" onclick="changePw()">Change password</button><span id="pwMsg"></span></div>'}
async function saveSetup(){const v=id=>$('f-'+id).value.trim(),ck=id=>$('f-'+id).checked;
 const list=id=>v(id)?v(id).split(',').map(x=>x.trim()).filter(Boolean):[];
 Object.assign(cfg,{baseDomain:v('baseDomain'),dnsttDomain:v('dnsttDomain'),slipDomain:v('slipDomain'),
 dnsttNsHost:v('dnsttNsHost'),slipNsHost:v('slipNsHost'),publicIp:v('publicIp'),remark:v('remark'),
 enableDnstt:ck('enableDnstt'),enableSlip:ck('enableSlip'),resolvers:list('resolvers'),dohResolvers:list('dohResolvers'),
 dotResolvers:list('dotResolvers'),mtu:+v('mtu'),congestion:v('congestion'),keepAliveMs:+v('keepAliveMs'),
 unknownSuffix:v('unknownSuffix'),socksAuth:ck('socksAuth'),socksUser:v('socksUser'),socksPass:v('socksPass'),
 dnsListen:v('dnsListen'),dnsttBackend:v('dnsttBackend'),slipBackend:v('slipBackend'),socksListen:v('socksListen'),
 panelListen:v('panelListen'),panelTls:ck('panelTls'),allowInsecurePanel:ck('allowInsecurePanel'),
 sshEnabled:ck('sshEnabled'),sshListen:v('sshListen'),sshAllowRemoteForward:ck('sshAllowRemoteForward'),
 tunnelBackend:v('tunnelBackend'),updateAutoCheck:ck('updateAutoCheck'),
 updateAutoInstall:ck('updateAutoInstall'),updateChannel:v('updateChannel')});
 try{const j=await api('/api/config',{method:'POST',body:JSON.stringify(cfg)});$('setupMsg').textContent=' Saved. '+j.note}catch(e){$('setupMsg').textContent=' Error: '+e.message}}
async function regen(what){if(!confirm('Regenerate '+what+'? Existing client links will stop working.'))return;
 await api('/api/regen',{method:'POST',body:JSON.stringify({what})});alert('Done. Get fresh links from Output.');loadSetup()}
async function changePw(){try{await api('/api/password',{method:'POST',body:JSON.stringify({current:$('f-curPw').value,new:$('f-newPw').value})});
 $('pwMsg').textContent=' Changed.'}catch(e){$('pwMsg').textContent=' Error: '+e.message}}

async function loadSSH(){const j=await api('/api/ssh');let h='';
 h+='<div class="card"><h2>SSH tunnel server</h2>'+
  '<p class="note">Forwarding-only SSH: <b>TCP port forwarding only — no shell, no PTY, no UDP</b> (UDP apps will not work through SSH; use DNSTT/Slipstream + SOCKS for those). '+
  'Simple accounts use a password, advanced accounts use a keypair. Links/configs for every account are below and in Output.</p>'+
  '<p>State: '+(j.enabled?'<span class="pill ok">enabled</span>':'<span class="pill bad">disabled — enable it in Setup</span>')+
  ' · listen <span class="mono">'+esc(j.listen||'-')+'</span>'+
  ' · remote forwarding (-R): '+(j.allowRemoteForward?'<span class="ok">allowed</span>':'off')+
  ' · DNSTT/Slipstream backend: <span class="mono">'+esc(j.tunnelBackend||'socks')+'</span></p>'+
  '<p class="note">Host key fingerprint: <span class="mono">'+esc(j.hostKeyFingerprint||'-')+'</span> '+copyBtn(j.hostKeyFingerprint||'')+'</p>';
 if(j.knownHosts)h+='<label>known_hosts line (pin this in clients)</label><div class="row"><div class="mono">'+esc(j.knownHosts)+'</div>'+copyBtn(j.knownHosts)+'</div>';
 h+='<button class="act" onclick="sshAdd(\'add-simple\')">Add simple (password) account</button>'+
  '<button class="act" onclick="sshAdd(\'add-advanced\')">Add advanced (key) account</button>'+
  '<button class="ghost" onclick="sshRegenHostKey()">Regenerate host key…</button><span id="sshMsg"></span>'+
  '<p class="note">Regenerating the host key changes the fingerprint above: every client will warn / refuse until its known_hosts is updated.</p></div>';
 const accts=j.accounts||[];
 h+='<div class="card"><h2>Accounts ('+esc(accts.length)+')</h2>';
 if(!accts.length)h+='<p class="note">No SSH accounts yet — add one above.</p>';
 else{h+='<table><tr><th>Account</th><th>Credential</th><th>Enabled</th><th>Expiry</th><th>Max sessions</th><th>Actions</th></tr>';
  accts.forEach((a,i)=>{const u=esc(a.username);
   h+='<tr><td><b>'+esc(a.name)+'</b> <span class="pill">'+esc(a.kind)+'</span><br><span class="mono">'+u+'</span>'+
    (a.created?'<br><span class="mut">created '+esc(a.created)+'</span>':'')+'</td><td>';
   if(a.kind==='simple')h+='<span class="mono">'+esc(a.password||'')+'</span> '+copyBtn(a.password||'');
   else h+='<span class="mono">'+esc(a.publicKey||'')+'</span> '+copyBtn(a.publicKey||'')+
    '<br><a href="/api/ssh/key?username='+esc(encodeURIComponent(a.username))+'"><button class="ghost small">Download private key (.pem)</button></a>';
   h+='</td><td>'+(a.enabled?'<span class="pill ok">enabled</span>':'<span class="pill bad">disabled</span>')+
    '<br><button class="ghost small" data-u="'+u+'" onclick="sshPost({action:\'toggle\',username:this.dataset.u})">'+(a.enabled?'Disable':'Enable')+'</button></td>'+
    '<td><div class="flex"><input type="date" id="ssh-exp-'+i+'" value="'+esc(a.expires||'')+'">'+
    '<button class="ghost small" data-u="'+u+'" onclick="sshSetExpiry(this,'+i+')">Save</button></div>'+
    (a.expired?'<span class="bad">expired</span>':a.expires?'<span class="mut">until '+esc(a.expires)+'</span>':'<span class="mut">never</span>')+'</td>'+
    '<td><div class="flex"><input type="number" min="0" id="ssh-max-'+i+'" value="'+esc(a.maxSessions)+'">'+
    '<button class="ghost small" data-u="'+u+'" onclick="sshSetMax(this,'+i+')">Save</button></div></td>'+
    '<td><button class="ghost small" data-u="'+u+'" data-k="'+esc(a.kind)+'" onclick="sshRegen(this)">Regen '+(a.kind==='simple'?'password':'key')+'</button>'+
    '<button class="ghost small" data-u="'+u+'" onclick="sshRemove(this)">Remove</button></td></tr>'});
  h+='</table><p class="note">Expiry: empty date = never expires. Max sessions: 0 = default (8). Changes apply immediately (SSH service restarts; existing sessions drop).</p>'}
 h+='</div>';
 for(const g of j.groups||[]){h+='<div class="card"><h2>'+esc(g.title)+'</h2>';
  for(const l of g.links||[])h+='<div class="row"><div class="mono">'+esc(l)+'</div>'+copyBtn(l)+'</div>';h+='</div>'}
 $('tab-ssh').innerHTML=h}
async function sshPost(body){try{await api('/api/ssh',{method:'POST',body:JSON.stringify(body)});loadSSH()}
 catch(e){alert(e.message);loadSSH()}}
async function sshAdd(action){const kind=action==='add-simple'?'simple (password)':'advanced (key)';
 const username=prompt('Username for the new '+kind+' account (leave empty to auto-generate):','');
 if(username===null)return;sshPost({action,username:username.trim()})}
function sshSetExpiry(el,i){sshPost({action:'set-expiry',username:el.dataset.u,expires:$('ssh-exp-'+i).value})}
function sshSetMax(el,i){const n=parseInt($('ssh-max-'+i).value,10);
 if(isNaN(n)||n<0){alert('Max sessions must be 0 or more (0 = default).');return}
 sshPost({action:'set-max-sessions',username:el.dataset.u,maxSessions:n})}
function sshRegen(el){const what=el.dataset.k==='simple'?'password':'keypair';
 if(!confirm('Regenerate the '+what+' for '+el.dataset.u+'? Existing client configs for this account will stop working.'))return;
 sshPost({action:'regen',username:el.dataset.u})}
function sshRemove(el){if(!confirm('Remove SSH account '+el.dataset.u+'? Its client configs will stop working.'))return;
 sshPost({action:'remove',username:el.dataset.u})}
async function sshRegenHostKey(){if(!confirm('Regenerate the SSH host key?\n\nThe host key fingerprint will change and EVERY SSH client will warn or refuse to connect until its known_hosts / pinned fingerprint is updated.'))return;
 try{await api('/api/regen',{method:'POST',body:JSON.stringify({what:'ssh-host-key'})});
  await loadSSH();const m=$('sshMsg');if(m)m.textContent=' Host key regenerated — update clients with the new fingerprint/known_hosts above.';
 }catch(e){alert(e.message)}}

async function loadDNS(){const o=await api('/api/output');
 let h='<div class="card"><h2>DNS records to create</h2><p class="note">Create these at your domain DNS provider. On Cloudflare the A records must be <b>DNS only (grey cloud)</b>, never proxied. Then run the Test page.</p>';
 h+='<table><tr><th>Type</th><th>Name</th><th>Value</th><th>TTL</th><th>Note</th><th></th></tr>';
 for(const r of o.dnsRecords)h+='<tr><td>'+esc(r.type)+'</td><td class="mono">'+esc(r.name)+'</td><td class="mono">'+esc(r.value)+'</td><td>'+esc(r.ttl)+'</td><td class="mut">'+esc(r.note)+'</td><td>'+copyBtn(r.value)+'</td></tr>';
 h+='</table></div>';$('tab-dns').innerHTML=h}

async function loadOutput(){const o=await api('/api/output');let h='';
 for(const w of o.warnings||[])h+='<div class="card warn">'+esc(w)+'</div>';
 for(const g of o.groups){h+='<div class="card"><h2>'+esc(g.title)+'</h2>';
  for(const l of g.links)h+='<div class="row"><div class="mono">'+esc(l)+'</div>'+copyBtn(l)+'</div>';h+='</div>'}
 h+='<div class="card"><h2>Raw official client commands</h2><pre>'+esc(o.rawCommands.join('\n'))+'</pre>'+copyBtn(o.rawCommands.join('\n'))+'</div>';
 h+='<div class="card"><h2>JSON</h2><pre>'+esc(o.json)+'</pre>'+copyBtn(o.json)+'</div>';
 h+='<div class="card"><h2>Subscription (all links)</h2><pre>'+esc(o.subscription)+'</pre>'+copyBtn(o.subscription)+
 ' <a href="/api/subscription"><button class="ghost">Download .txt</button></a> <a href="/api/subscription?b64=1"><button class="ghost">Download base64</button></a>'+
 '<h3>Base64</h3><pre>'+esc(o.subscriptionB64)+'</pre>'+copyBtn(o.subscriptionB64)+'</div>';
 $('tab-output').innerHTML=h}

function loadTest(){$('tab-test').innerHTML='<div class="card"><h2>Test / doctor</h2>'+
 '<p class="note">Checks binaries, config, delegation (NS + A via public resolvers) and runs a real end-to-end test: bundled client → demux → tunnel → SOCKS → local echo. Public-resolver test additionally goes through your first configured resolver like a real client (slower).</p>'+
 '<button class="act" onclick="runTest(false)">Run test</button><button class="ghost" onclick="runTest(true)">Run + public resolver</button>'+
 '<div id="testOut" style="margin-top:12px"></div></div>'}
async function runTest(pub){$('testOut').innerHTML='<p class="mut">Running… end-to-end tests can take up to a minute.</p>';
 try{const j=await api('/api/test'+(pub?'?public=1':''));let h='<table><tr><th>Check</th><th>Result</th><th>Detail</th><th>Time</th></tr>';
 for(const c of j.checks){const cls=c.status==='pass'?'ok':c.status==='fail'?'bad':c.status==='warn'?'warn':'mut';
 h+='<tr><td>'+esc(c.name)+'</td><td class="'+cls+'">'+esc(c.status)+'</td><td>'+esc(c.detail)+'</td><td>'+(c.ms?c.ms+' ms':'')+'</td></tr>'}
 $('testOut').innerHTML=h+'</table>'}catch(e){$('testOut').innerHTML='<p class="bad">'+esc(e.message)+'</p>'}}

async function loadLogs(){const name=($('logSvc')||{}).value||'panel';
 $('tab-logs').innerHTML='<div class="card"><h2>Logs</h2><select id="logSvc" onchange="loadLogs()">'+
 ['panel','dnstt','slipstream','demux','socks','ssh'].map(n=>'<option '+(n===name?'selected':'')+'>'+n+'</option>').join('')+
 '</select><button class="ghost" onclick="loadLogs()">Refresh</button><pre id="logPre">loading…</pre></div>';
 const j=await api('/api/logs?service='+name);$('logPre').textContent=(j.lines||[]).join('\n')||'(empty)'}

async function start(){buildTabs();try{await api('/api/status');$('login').classList.add('hidden');$('app').classList.remove('hidden');show('dashboard')}catch{showLogin()}}
start();
</script></body></html>
`
