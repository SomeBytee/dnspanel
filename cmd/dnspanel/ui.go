package main

const indexHTML = `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>dnspanel — DNSTT + Slipstream</title>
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
</style></head><body>
<div id="login" class="hidden"><div class="card">
<h2>dnspanel login</h2>
<label>Panel password</label><input id="pw" type="password" autocomplete="current-password">
<button class="act" onclick="login()">Login</button><p id="loginErr" class="bad"></p>
<p class="note">Self-signed HTTPS: your browser warning is expected. Verify the cert fingerprint printed by the installer / <span class="mono">dnspanel status</span>.</p>
</div></div>

<div id="app" class="hidden">
<header><h1>dnspanel</h1><span class="sub">DNSTT + Slipstream on one UDP/53</span>
<span style="flex:1"></span><button class="ghost small" onclick="logout()">Logout</button></header>
<nav id="tabs"></nav>
<main>
<section id="tab-dashboard"></section>
<section id="tab-setup" class="hidden"></section>
<section id="tab-dns" class="hidden"></section>
<section id="tab-output" class="hidden"></section>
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

const tabs=['dashboard','setup','dns','output','test','logs'];
const titles={dashboard:'Dashboard',setup:'Setup',dns:'DNS Records',output:'Output / Links',test:'Test',logs:'Logs'};
function buildTabs(){$('tabs').innerHTML=tabs.map(t=>'<button id="btn-'+t+'" onclick="show(\''+t+'\')">'+titles[t]+'</button>').join('')}
async function show(t){tabs.forEach(x=>{$('tab-'+x).classList.toggle('hidden',x!==t);$('btn-'+x).classList.toggle('on',x===t)});
 if(t==='dashboard')loadDash();if(t==='setup')loadSetup();if(t==='dns')loadDNS();if(t==='output')loadOutput();if(t==='logs')loadLogs();if(t==='test')loadTest()}
function copyBtn(text){return '<button class="ghost small" onclick="navigator.clipboard.writeText(this.dataset.v);this.textContent=\'Copied\'" data-v="'+esc(text)+'">Copy</button>'}

async function loadDash(){const s=await api('/api/status');
 let h='<div class="card"><h2>Status</h2><p class="note">Version '+esc(s.version)+' · panel uptime '+esc(s.uptime)+
 ' · public IP '+(esc(s.publicIp)||'<span class="warn">not set</span>')+' · configured: '+(s.configured?'<span class="ok">yes</span>':'<span class="warn">no — fill Setup</span>')+'</p>';
 h+='<table><tr><th>Service</th><th>State</th><th>Uptime</th><th>Restarts</th><th>Error</th><th>Actions</th></tr>';
 for(const v of s.services){h+='<tr><td>'+esc(v.name)+'</td><td>'+(v.running?'<span class="pill ok">running</span>':'<span class="pill bad">stopped</span>')+
 '</td><td>'+esc(v.uptime||'-')+'</td><td>'+v.restarts+'</td><td class="bad">'+esc(v.lastErr||'')+'</td><td>'+
 (v.name!=='panel'?'<button class="ghost small" onclick="svc(\''+v.name+'\',\'restart\')">Restart</button><button class="ghost small" onclick="svc(\''+v.name+'\',\''+(v.running?'stop':'start')+'\')">'+(v.running?'Stop':'Start')+'</button>':'')+'</td></tr>'}
 h+='</table>';
 if(s.demux)h+='<p class="note">Demux queries — DNSTT: '+s.demux.dnsttQueries+' (answered '+s.demux.dnsttResponses+') · Slipstream: '+s.demux.slipQueries+' (answered '+s.demux.slipResponses+') · unknown suffix: '+s.demux.unknown+'</p>';
 if(s.socks)h+='<p class="note">SOCKS connections: '+s.socks.connections+' · active '+s.socks.active+' · bytes '+s.socks.bytes+' · auth failures '+s.socks.authFailures+'</p>';
 h+='<p class="note">Panel cert SHA-256: <span class="mono">'+esc(s.panelCertSha256)+'</span></p></div>';
 $('tab-dashboard').innerHTML=h}
async function svc(name,action){await api('/api/service',{method:'POST',body:JSON.stringify({name,action})});setTimeout(loadDash,800)}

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
 panelListen:v('panelListen'),panelTls:ck('panelTls'),allowInsecurePanel:ck('allowInsecurePanel')});
 try{const j=await api('/api/config',{method:'POST',body:JSON.stringify(cfg)});$('setupMsg').textContent=' Saved. '+j.note}catch(e){$('setupMsg').textContent=' Error: '+e.message}}
async function regen(what){if(!confirm('Regenerate '+what+'? Existing client links will stop working.'))return;
 await api('/api/regen',{method:'POST',body:JSON.stringify({what})});alert('Done. Get fresh links from Output.');loadSetup()}
async function changePw(){try{await api('/api/password',{method:'POST',body:JSON.stringify({current:$('f-curPw').value,new:$('f-newPw').value})});
 $('pwMsg').textContent=' Changed.'}catch(e){$('pwMsg').textContent=' Error: '+e.message}}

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
 ['panel','dnstt','slipstream','demux','socks'].map(n=>'<option '+(n===name?'selected':'')+'>'+n+'</option>').join('')+
 '</select><button class="ghost" onclick="loadLogs()">Refresh</button><pre id="logPre">loading…</pre></div>';
 const j=await api('/api/logs?service='+name);$('logPre').textContent=(j.lines||[]).join('\n')||'(empty)'}

async function start(){buildTabs();try{await api('/api/status');$('login').classList.add('hidden');$('app').classList.remove('hidden');show('dashboard')}catch{showLogin()}}
start();
</script></body></html>
`
