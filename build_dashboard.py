"""
BeaconWatch - dashboard builder
==============================
Reads the engine output (alerts.json) and emits a single self-contained
dashboard.html with the data embedded. No server, no build step, no CDN
dependency for data - open the file and it renders.
"""
import json

data = json.load(open("alerts.json"))
PAYLOAD = json.dumps(data)

HTML = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>BeaconWatch - SOC Console</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Space+Grotesk:wght@400;500;600;700&family=Inter:wght@400;500;600&family=JetBrains+Mono:wght@400;500;700&display=swap" rel="stylesheet">
<style>
:root{
  --bg:#0e1320; --bg2:#131a2b; --surface:#1a2236; --surface2:#202a42;
  --line:#27324d; --text:#e7ecf7; --muted:#8b98b6; --faint:#5d6885;
  --beacon:#ffc857;
  --crit:#ff5d6c; --high:#ff9e44; --med:#ffd45e; --low:#5db3ff;
  --crit-d:#3a1620; --high-d:#3a2614; --med-d:#332c12; --low-d:#152838;
}
*{box-sizing:border-box}
html,body{margin:0}
body{
  background:
    radial-gradient(1200px 600px at 85% -10%, #182votes 0%, transparent 60%),
    var(--bg);
  background-color:var(--bg);
  color:var(--text); font-family:'Inter',system-ui,sans-serif;
  -webkit-font-smoothing:antialiased; line-height:1.45;
  padding:22px clamp(14px,3vw,34px) 60px;
}
.wrap{max-width:1180px;margin:0 auto}
h1,h2,h3{font-family:'Space Grotesk',sans-serif;margin:0;letter-spacing:-.01em}
.mono{font-family:'JetBrains Mono',monospace}

/* ---- topbar ---- */
.top{display:flex;align-items:center;gap:16px;flex-wrap:wrap;
  padding-bottom:18px;border-bottom:1px solid var(--line);margin-bottom:22px}
.brand{display:flex;align-items:center;gap:13px}
.beacon{width:34px;height:34px;border-radius:9px;position:relative;
  background:linear-gradient(150deg,#2a3css,#171f33);border:1px solid var(--line);
  display:grid;place-items:center;flex:0 0 auto}
.beacon::before{content:"";width:11px;height:11px;border-radius:50%;
  background:var(--beacon);box-shadow:0 0 0 4px rgba(255,200,87,.16),0 0 16px 2px rgba(255,200,87,.55)}
.brand .name{font-family:'Space Grotesk';font-weight:700;font-size:19px;letter-spacing:-.02em}
.brand .name b{color:var(--beacon);font-weight:700}
.brand .sub{font-size:12px;color:var(--muted);margin-top:1px}
.top .right{margin-left:auto;display:flex;align-items:center;gap:18px;flex-wrap:wrap}
.live{display:flex;align-items:center;gap:8px;font-size:12.5px;color:var(--muted);
  font-family:'JetBrains Mono'}
.dot{width:8px;height:8px;border-radius:50%;background:#3ddc84;
  box-shadow:0 0 0 0 rgba(61,220,132,.6);animation:pulse 2.2s infinite}
.win{font-family:'JetBrains Mono';font-size:12.5px;color:var(--faint)}
.win b{color:var(--text);font-weight:500}
@keyframes pulse{0%{box-shadow:0 0 0 0 rgba(61,220,132,.5)}70%{box-shadow:0 0 0 7px rgba(61,220,132,0)}100%{box-shadow:0 0 0 0 rgba(61,220,132,0)}}

/* ---- kpis ---- */
.kpis{display:grid;grid-template-columns:repeat(4,1fr);gap:13px;margin-bottom:22px}
.kpi{background:var(--surface);border:1px solid var(--line);border-radius:13px;
  padding:15px 16px;position:relative;overflow:hidden}
.kpi .lab{font-size:11px;letter-spacing:.08em;text-transform:uppercase;color:var(--muted);font-weight:600}
.kpi .val{font-family:'Space Grotesk';font-weight:600;font-size:30px;margin-top:7px;line-height:1;
  font-variant-numeric:tabular-nums}
.kpi .meta{font-size:11.5px;color:var(--faint);margin-top:6px;font-family:'JetBrains Mono'}
.kpi.breach{border-color:rgba(255,93,108,.4)}
.kpi.breach .val{color:var(--crit)}
.kpi.breach::after{content:"";position:absolute;inset:0;
  background:radial-gradient(120px 60px at 100% 0,rgba(255,93,108,.16),transparent 70%)}

/* ---- main grid ---- */
.grid{display:grid;grid-template-columns:1.85fr 1fr;gap:18px;align-items:start}
.panel{background:var(--bg2);border:1px solid var(--line);border-radius:15px;overflow:hidden}
.phead{display:flex;align-items:center;justify-content:space-between;
  padding:14px 17px;border-bottom:1px solid var(--line)}
.phead h2{font-size:14px;font-weight:600;letter-spacing:.01em}
.phead .count{font-family:'JetBrains Mono';font-size:12px;color:var(--muted)}

/* ---- alert feed ---- */
.feed{padding:10px;display:flex;flex-direction:column;gap:9px;max-height:560px;overflow:auto}
.alert{background:var(--surface);border:1px solid var(--line);border-left-width:3px;
  border-radius:11px;padding:13px 15px;position:relative;
  opacity:0;transform:translateY(8px);animation:rise .5s forwards}
@keyframes rise{to{opacity:1;transform:none}}
.alert .row1{display:flex;align-items:center;gap:10px;flex-wrap:wrap}
.sev{font-size:10.5px;font-weight:700;letter-spacing:.06em;text-transform:uppercase;
  padding:3px 8px;border-radius:6px;font-family:'JetBrains Mono'}
.ip{font-family:'JetBrains Mono';font-weight:500;font-size:14px;color:var(--text)}
.risk{margin-left:auto;display:flex;align-items:center;gap:9px;font-family:'JetBrains Mono';font-size:12px;color:var(--muted)}
.meter{width:78px;height:6px;border-radius:4px;background:var(--surface2);overflow:hidden}
.meter i{display:block;height:100%;width:0;border-radius:4px;transition:width 1s cubic-bezier(.2,.8,.2,1)}
.tags{display:flex;gap:6px;flex-wrap:wrap;margin-top:9px}
.tag{font-family:'JetBrains Mono';font-size:10.5px;color:var(--muted);
  background:var(--surface2);border:1px solid var(--line);padding:2px 7px;border-radius:5px}
.reason{font-size:12.5px;color:var(--muted);margin-top:9px;line-height:1.5}
.reason b{color:var(--text);font-weight:500}

/* critical = the one signature moment */
.alert.s-Critical{border-left-color:var(--crit);
  background:linear-gradient(100deg,var(--crit-d),var(--surface) 55%)}
.alert.s-Critical::after{content:"";position:absolute;top:0;left:0;height:100%;width:2px;
  background:linear-gradient(180deg,transparent,var(--crit),transparent);
  animation:scan 2.6s ease-in-out infinite;opacity:.7}
@keyframes scan{0%{transform:translateX(0)}50%{transform:translateX(40px)}100%{transform:translateX(0)}}
.alert.s-High{border-left-color:var(--high)}
.alert.s-Medium{border-left-color:var(--med)}
.alert.s-Low{border-left-color:var(--low)}
.sev.s-Critical{color:var(--crit);background:var(--crit-d)}
.sev.s-High{color:var(--high);background:var(--high-d)}
.sev.s-Medium{color:var(--med);background:var(--med-d)}
.sev.s-Low{color:var(--low);background:var(--low-d)}

/* ---- right column ---- */
.side{display:flex;flex-direction:column;gap:18px}
.sevbars{padding:15px 17px;display:flex;flex-direction:column;gap:11px}
.sevbar .l{display:flex;justify-content:space-between;font-size:12.5px;margin-bottom:5px}
.sevbar .l span:first-child{color:var(--muted);font-weight:500}
.sevbar .l span:last-child{font-family:'JetBrains Mono';color:var(--text)}
.track{height:8px;border-radius:5px;background:var(--surface);overflow:hidden}
.track i{display:block;height:100%;width:0;border-radius:5px;transition:width .9s cubic-bezier(.2,.8,.2,1)}
.detectors{padding:6px 17px 16px}
.det{display:flex;align-items:center;justify-content:space-between;
  padding:9px 0;border-bottom:1px solid var(--line);font-size:12.5px}
.det:last-child{border-bottom:0}
.det .n{color:var(--muted)}
.det .v{font-family:'JetBrains Mono';color:var(--text)}
.det .v.ml{color:var(--beacon)}

/* ---- timeline ---- */
.tl{margin-top:18px}
.tlwrap{padding:16px 17px 20px}
.legend{display:flex;gap:16px;font-size:11.5px;color:var(--muted);font-family:'JetBrains Mono';margin-bottom:12px}
.legend span{display:inline-flex;align-items:center;gap:6px}
.legend i{width:9px;height:9px;border-radius:2px;display:inline-block}
svg{display:block;width:100%;height:auto;overflow:visible}
.bar{transition:opacity .2s}
.axis{fill:var(--faint);font-family:'JetBrains Mono';font-size:9px}

.foot{margin-top:26px;display:flex;justify-content:space-between;gap:12px;flex-wrap:wrap;
  font-size:11.5px;color:var(--faint);font-family:'JetBrains Mono'}
.foot b{color:var(--muted);font-weight:500}

@media (max-width:860px){
  .kpis{grid-template-columns:repeat(2,1fr)}
  .grid{grid-template-columns:1fr}
}
@media (prefers-reduced-motion:reduce){
  *{animation:none!important;transition:none!important}
  .alert{opacity:1;transform:none}
}
</style>
</head>
<body>
<div class="wrap">

  <div class="top">
    <div class="brand">
      <div class="beacon"></div>
      <div>
        <div class="name">Beacon<b>Watch</b></div>
        <div class="sub">SSH authentication log monitor &middot; hybrid rules + ML</div>
      </div>
    </div>
    <div class="right">
      <div class="live"><span class="dot"></span>MONITORING</div>
      <div class="win">window&nbsp; <b id="win"></b></div>
    </div>
  </div>

  <div class="kpis" id="kpis"></div>

  <div class="grid">
    <div class="panel">
      <div class="phead">
        <h2>Alert triage</h2>
        <span class="count" id="acount"></span>
      </div>
      <div class="feed" id="feed"></div>
    </div>

    <div class="side">
      <div class="panel">
        <div class="phead"><h2>Severity</h2></div>
        <div class="sevbars" id="sevbars"></div>
      </div>
      <div class="panel">
        <div class="phead"><h2>Detection coverage</h2></div>
        <div class="detectors" id="detectors"></div>
      </div>
    </div>
  </div>

  <div class="panel tl">
    <div class="phead"><h2>Attack timeline</h2><span class="count">hourly &middot; failed vs accepted</span></div>
    <div class="tlwrap">
      <div class="legend">
        <span><i style="background:var(--crit)"></i>failed auth</span>
        <span><i style="background:var(--low)"></i>accepted auth</span>
      </div>
      <div id="chart"></div>
    </div>
  </div>

  <div class="foot">
    <span>BeaconWatch &middot; hybrid threat detection engine &middot; built by <b>Yusuf Bu&#287;ra Sancaktar</b></span>
    <span>engine: Python &middot; pandas &middot; scikit-learn IsolationForest</span>
  </div>

</div>

<script>
const DATA = __PAYLOAD__;
const S = DATA.summary, A = DATA.alerts, TL = DATA.timeline;
const sev = {Critical:'--crit',High:'--high',Medium:'--med',Low:'--low'};
const cssv = v => getComputedStyle(document.documentElement).getPropertyValue(v).trim();

document.getElementById('win').textContent = S.window;

/* KPIs */
const kpis = [
  {lab:'Events analyzed', val:S.events.toLocaleString(), meta:S.unique_ips+' unique source IPs'},
  {lab:'Alerts raised', val:S.alerts, meta:S.by_severity.Critical+' critical, '+S.by_severity.High+' high'},
  {lab:'Detectors', val:'5+ML', meta:'rules + IsolationForest'},
  {lab:'Compromises', val:S.breaches, meta:S.breaches?'account takeover detected':'none detected', breach:S.breaches>0},
];
document.getElementById('kpis').innerHTML = kpis.map(k=>`
  <div class="kpi ${k.breach?'breach':''}">
    <div class="lab">${k.lab}</div>
    <div class="val">${k.val}</div>
    <div class="meta">${k.meta}</div>
  </div>`).join('');

/* Alerts */
document.getElementById('acount').textContent = A.length + ' active';
document.getElementById('feed').innerHTML = A.map((a,i)=>`
  <div class="alert s-${a.severity}" style="animation-delay:${i*70}ms">
    <div class="row1">
      <span class="sev s-${a.severity}">${a.severity}</span>
      <span class="ip">${a.ip}</span>
      <span class="risk">risk
        <span class="meter"><i data-w="${a.risk}" style="background:var(${sev[a.severity]})"></i></span>
        <b style="color:var(${sev[a.severity]})">${a.risk}</b>
      </span>
    </div>
    <div class="tags">${a.tags.map(t=>`<span class="tag">${t}</span>`).join('')}</div>
    <div class="reason">${a.reasons.map(r=>r.replace(/'([^']+)'/g,"<b>$1</b>")).join(' &middot; ')}</div>
  </div>`).join('');

/* Severity bars */
const order=['Critical','High','Medium','Low'];
const maxS=Math.max(...order.map(s=>S.by_severity[s]),1);
document.getElementById('sevbars').innerHTML = order.map(s=>`
  <div class="sevbar">
    <div class="l"><span>${s}</span><span>${S.by_severity[s]}</span></div>
    <div class="track"><i data-w="${S.by_severity[s]/maxS*100}" style="background:var(${sev[s]})"></i></div>
  </div>`).join('');

/* Detector coverage */
const allTags=[...new Set(A.flatMap(a=>a.tags))];
const label={BRUTE_FORCE:'Brute force',CREDENTIAL_STUFFING:'Credential stuffing',
  USER_ENUMERATION:'User enumeration',ATTACK_SUCCESS:'Account takeover',
  OFF_HOURS_LOGIN:'Off-hours access',ANOMALY:'Statistical anomaly'};
const dets=['ATTACK_SUCCESS','BRUTE_FORCE','CREDENTIAL_STUFFING','USER_ENUMERATION','OFF_HOURS_LOGIN','ANOMALY'];
document.getElementById('detectors').innerHTML = dets.map(t=>{
  const n=A.filter(a=>a.tags.includes(t)).length;
  const ml=(t==='ANOMALY');
  return `<div class="det"><span class="n">${label[t]}${ml?' &middot; ML':''}</span>
    <span class="v ${ml?'ml':''}">${n?n+' hit'+(n>1?'s':''):'clear'}</span></div>`;
}).join('');

/* Timeline chart (hand-drawn SVG) */
(function(){
  const W=720,H=150,pad={l:6,r:6,t:8,b:18};
  const iw=W-pad.l-pad.r, ih=H-pad.t-pad.b;
  const max=Math.max(...TL.map(d=>d.failed+d.accepted),1);
  const bw=iw/TL.length;
  let bars='';
  TL.forEach((d,i)=>{
    const x=pad.l+i*bw;
    const fh=d.failed/max*ih, ah=d.accepted/max*ih;
    const w=Math.max(bw-1.4,1.2);
    if(ah>0) bars+=`<rect class="bar" x="${x.toFixed(1)}" y="${(pad.t+ih-ah).toFixed(1)}" width="${w.toFixed(1)}" height="${ah.toFixed(1)}" rx="1" fill="${cssv('--low')}" opacity=".9"/>`;
    if(fh>0) bars+=`<rect class="bar" x="${x.toFixed(1)}" y="${(pad.t+ih-ah-fh).toFixed(1)}" width="${w.toFixed(1)}" height="${fh.toFixed(1)}" rx="1" fill="${cssv('--crit')}"/>`;
  });
  // sparse x labels
  let ax='';
  [0,Math.floor(TL.length/2),TL.length-1].forEach(i=>{
    const x=pad.l+i*bw+bw/2;
    ax+=`<text class="axis" x="${x.toFixed(1)}" y="${H-5}" text-anchor="middle">${TL[i].t}</text>`;
  });
  document.getElementById('chart').innerHTML =
    `<svg viewBox="0 0 ${W} ${H}" preserveAspectRatio="none" style="height:160px">
       <line x1="${pad.l}" y1="${pad.t+ih+.5}" x2="${W-pad.r}" y2="${pad.t+ih+.5}" stroke="${cssv('--line')}"/>
       ${bars}${ax}</svg>`;
})();

/* animate meters after paint */
requestAnimationFrame(()=>requestAnimationFrame(()=>{
  document.querySelectorAll('[data-w]').forEach(el=>el.style.width=el.dataset.w+'%');
}));
</script>
</body>
</html>"""

# guard against accidental garbage from editing; fix known typos in gradient/color tokens
HTML = (HTML
        .replace("#182votes", "#182033")
        .replace("#2a3css", "#2a3550")
        .replace("__PAYLOAD__", PAYLOAD))

open("dashboard.html", "w").write(HTML)
print("Wrote dashboard.html (%d bytes)" % len(HTML))
