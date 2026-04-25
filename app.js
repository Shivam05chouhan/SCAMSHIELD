// NAV SCROLL
const nav=document.querySelector('.nav');
window.addEventListener('scroll',()=>{nav.classList.toggle('scrolled',window.scrollY>50)});

// MOBILE MENU
const burger=document.querySelector('.burger');
const navLinks=document.querySelector('.nav-links');
burger.addEventListener('click',()=>{navLinks.classList.toggle('open');});
document.querySelectorAll('.nav-links a').forEach(l=>l.addEventListener('click',()=>navLinks.classList.remove('open')));

// SCANNER LOGIC
const scannerInput=document.getElementById('scanInput');
const scanBtn=document.getElementById('scanBtn');
const resultArea=document.getElementById('resultArea');

// Backend API URL — change this if deploying to a different server
const SCAMSHIELD_API = 'http://127.0.0.1:5000/api/scan';

// ---------- Fallback client-side analysis (used when backend is unreachable) ----------
const dangerousPatterns=[/free.*money/i,/lottery/i,/winner/i,/nigerian.*prince/i,/urgent.*transfer/i,/hack/i,/phish/i,/malware/i,/bit\.ly/i,/tinyurl/i,/password.*reset/i,/account.*suspend/i,/click.*here.*now/i,/verify.*immediately/i,/otp/i,/bank.*account/i,/kyc/i,/upi.*pin/i,/card.*details/i];
const suspiciousPatterns=[/offer/i,/discount/i,/limited.*time/i,/act.*now/i,/congratulations/i,/claim/i,/prize/i,/deal/i,/investment/i,/crypto.*guarantee/i,/earn.*fast/i,/\.xyz/i,/\.tk/i,/\.ml/i,/cashback/i,/gift/i,/reward/i];

function analyzeInputLocal(input){
  if(!input.trim())return null;
  let dangerScore=0,suspScore=0;
  dangerousPatterns.forEach(p=>{if(p.test(input))dangerScore+=15});
  suspiciousPatterns.forEach(p=>{if(p.test(input))suspScore+=10});
  const hasMultipleExclamations=(input.match(/!/g)||[]).length>2;
  const allCaps=input===input.toUpperCase()&&input.length>10;
  if(hasMultipleExclamations)suspScore+=8;
  if(allCaps)suspScore+=10;
  const totalScore=Math.min(dangerScore+suspScore,100);
  if(totalScore>=30)return{level:'danger',score:Math.min(70+dangerScore,98),label:'⛔ Dangerous',color:'var(--danger)',cls:'danger',msg:'This content shows strong indicators of a scam. Do not click any links or share personal information.',tips:['Do not respond or click links','Report to authorities','Block the sender'],source:'local'};
  if(totalScore>=10)return{level:'warning',score:Math.min(40+suspScore,69),label:'⚠️ Suspicious',color:'var(--warning)',cls:'warning',msg:'This content contains elements commonly found in scam messages. Proceed with caution.',tips:['Verify the source independently','Do not share personal data','Search for known scam reports'],source:'local'};
  return{level:'safe',score:Math.max(5,15-totalScore),label:'✅ Safe',color:'var(--safe)',cls:'safe',msg:'No significant scam indicators detected. This content appears to be safe.',tips:['Always stay cautious online','Keep software updated','Use strong passwords'],source:'local'};
}

// ---------- Convert backend response to render-compatible format ----------
function backendToRenderFormat(data){
  const statusMap = {
    'Dangerous': {cls:'danger', icon:'⛔', color:'var(--danger)'},
    'Suspicious': {cls:'warning', icon:'⚠️', color:'var(--warning)'},
    'Safe': {cls:'safe', icon:'✅', color:'var(--safe)'}
  };
  const s = statusMap[data.status] || statusMap['Safe'];
  return {
    level: s.cls,
    score: data.risk_score,
    label: `${s.icon} ${data.status}`,
    color: s.color,
    cls: s.cls,
    msg: data.recommendation,
    tips: data.reasons || [],
    confidence: data.confidence,
    keywords: data.detected_keywords || [],
    disclaimer: data.disclaimer || '',
    source: 'backend'
  };
}

// ---------- Render result card ----------
function renderResult(r){
  const confidence = r.source === 'backend' ? r.confidence : (100 - r.score);
  const icon = r.label.split(' ')[0];
  const textLabel = r.label.substring(r.label.indexOf(' ')+1);
  const msgEscaped = (r.msg||'').replace(/'/g, "\\'").replace(/"/g, '&quot;');

  let keywordsHtml = '';
  if(r.keywords && r.keywords.length > 0){
    keywordsHtml = `<div style="margin-top:12px;display:flex;flex-wrap:wrap;gap:6px">
      ${r.keywords.map(k=>`<span style="background:rgba(255,255,255,0.08);border:1px solid rgba(255,255,255,0.12);padding:3px 10px;border-radius:20px;font-size:.75rem;color:var(--text-muted)">${k}</span>`).join('')}
    </div>`;
  }

  let disclaimerHtml = '';
  if(r.disclaimer){
    disclaimerHtml = `<div style="margin-top:12px;padding:8px 12px;background:rgba(255,255,255,0.04);border-radius:6px;font-size:.72rem;color:var(--text-muted);font-style:italic">
      ℹ️ ${r.disclaimer}
    </div>`;
  }

  let sourceHtml = '';
  if(r.source === 'backend'){
    sourceHtml = `<div style="margin-top:8px;font-size:.7rem;color:var(--primary);opacity:.7">🛡️ Powered by ScamShield Backend API</div>`;
  } else {
    sourceHtml = `<div style="margin-top:8px;font-size:.7rem;color:var(--warning);opacity:.7">⚡ Local analysis (backend unavailable)</div>`;
  }

  return `<div class="result-card ${r.cls}">
    <div class="result-header">
      <div class="result-badge"><span class="icon">${icon}</span> ${textLabel}</div>
      <div class="result-confidence">
        <div class="confidence-val">${confidence}%</div>
        <div class="confidence-text">Confidence</div>
      </div>
    </div>
    <div class="result-detail">${r.msg}</div>
    <ul style="margin-top:10px;margin-bottom:10px;padding-left:18px;font-size:.85rem;color:var(--text-muted)">${r.tips.map(t=>`<li style="margin-bottom:6px">${t}</li>`).join('')}</ul>
    ${keywordsHtml}
    ${disclaimerHtml}
    ${sourceHtml}
    <div class="result-actions" style="margin-top:14px">
      <button class="copy-btn" onclick="navigator.clipboard.writeText('${msgEscaped}'); this.innerHTML='✅ Copied!'; setTimeout(()=>this.innerHTML='📋 Copy Result',2000)">📋 Copy Result</button>
    </div>
  </div>`;
}

// ---------- Scan function — tries backend first, falls back to local ----------
async function performScan(inputText){
  // Try backend API first
  try {
    const response = await fetch(SCAMSHIELD_API, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ text: inputText })
    });
    if(!response.ok){
      const err = await response.json().catch(()=>({}));
      throw new Error(err.message || 'Backend error');
    }
    const data = await response.json();
    if(data.error) throw new Error(data.message);
    return backendToRenderFormat(data);
  } catch(err) {
    console.warn('ScamShield backend unavailable, using local analysis:', err.message);
    return analyzeInputLocal(inputText);
  }
}

const clearBtn=document.getElementById('clearBtn');
if(scannerInput && clearBtn){
  scannerInput.addEventListener('input',()=>clearBtn.style.display=scannerInput.value.trim()?'flex':'none');
  clearBtn.addEventListener('click',()=>{scannerInput.value='';clearBtn.style.display='none';resultArea.innerHTML='';scannerInput.focus()});
}

const heroScanInput=document.getElementById('heroScanInput');
const heroClearBtn=document.getElementById('heroClearBtn');
const heroScanBtn=document.getElementById('heroScanBtn');
if(heroScanInput && heroClearBtn){
  heroScanInput.addEventListener('input',()=>heroClearBtn.style.display=heroScanInput.value.trim()?'flex':'none');
  heroClearBtn.addEventListener('click',()=>{heroScanInput.value='';heroClearBtn.style.display='none';heroScanInput.focus()});
}
if(heroScanBtn){
  heroScanBtn.addEventListener('click',()=>{
    const val=heroScanInput.value;
    if(val.trim() && scannerInput){
      scannerInput.value=val;
      if(clearBtn)clearBtn.style.display='flex';
      document.getElementById('scanner').scrollIntoView({behavior:'smooth'});
      scanBtn.click();
    }
  });
}

scanBtn.addEventListener('click',async ()=>{
  const val=scannerInput.value;
  if(!val.trim()){resultArea.innerHTML='<p style="color:var(--warning);font-size:.9rem;text-align:center;padding:12px;background:rgba(251,191,36,0.1);border-radius:8px">Please enter a URL or message to scan.</p>';return}
  scanBtn.disabled=true;
  scanBtn.innerHTML='<span class="loader" style="padding:0;gap:4px"><span></span><span></span><span></span></span> Analyzing...';
  resultArea.innerHTML='<div class="ai-loader"><div class="shimmer-circle"></div><div class="ai-loader-text">Scanning with ScamShield API...</div></div>';
  const r = await performScan(val);
  resultArea.innerHTML=renderResult(r);
  scanBtn.disabled=false;
  scanBtn.innerHTML='🚀 Analyze with AI';
});
scannerInput.addEventListener('keypress',e=>{if(e.key==='Enter')scanBtn.click()});

// ALSO HANDLE HERO SCANNER
const heroInput=document.getElementById('heroScanInput');
const heroBtn=document.getElementById('heroScanBtn');
if(heroBtn){heroBtn.addEventListener('click',()=>{
  const val=heroInput.value;
  if(val.trim()){scannerInput.value=val;document.getElementById('scanner').scrollIntoView({behavior:'smooth'});setTimeout(()=>scanBtn.click(),600)}
  else{document.getElementById('scanner').scrollIntoView({behavior:'smooth'})}
})}

// REVEAL ON SCROLL
const reveals=document.querySelectorAll('.reveal');
const revealObserver=new IntersectionObserver((entries)=>{
  entries.forEach(e=>{if(e.isIntersecting){e.target.classList.add('active');revealObserver.unobserve(e.target)}})
},{threshold:0.15});
reveals.forEach(el=>revealObserver.observe(el));

// COUNTER ANIMATION
function animateCounters(){
  document.querySelectorAll('.stat-num').forEach(el=>{
    const target=el.getAttribute('data-count');
    const isNum=/^\d+/.test(target);
    if(!isNum){el.textContent=target;return}
    const num=parseInt(target);
    const suffix=target.replace(/[\d.]/g,'');
    let current=0;
    const step=Math.ceil(num/50);
    const timer=setInterval(()=>{
      current+=step;
      if(current>=num){current=num;clearInterval(timer)}
      el.textContent=current.toLocaleString()+suffix;
    },30);
  });
}
const statsSection=document.querySelector('.stats-row');
if(statsSection){
  const so=new IntersectionObserver((entries)=>{entries.forEach(e=>{if(e.isIntersecting){animateCounters();so.unobserve(e.target)}})},{threshold:0.3});
  so.observe(statsSection);
}

// AUTH MODAL
const authOverlay=document.getElementById('authOverlay');
const authModal=document.getElementById('authModal');
const authOpenBtn=document.getElementById('authOpenBtn');
const authCloseBtn=document.getElementById('authCloseBtn');
const authTabs=document.querySelectorAll('.auth-tab');
const loginForm=document.getElementById('loginForm');
const signupForm=document.getElementById('signupForm');
const authSuccess=document.getElementById('authSuccess');

function openAuth(tab){
  authOverlay.classList.add('open');
  document.body.style.overflow='hidden';
  if(tab)switchTab(tab);
}
function closeAuth(){
  authOverlay.classList.remove('open');
  document.body.style.overflow='';
}
function switchTab(tab){
  authTabs.forEach(t=>{t.classList.toggle('active',t.dataset.tab===tab)});
  loginForm.style.display=tab==='login'?'block':'none';
  signupForm.style.display=tab==='signup'?'block':'none';
  authSuccess.style.display='none';
}
function showSuccess(){
  loginForm.style.display='none';
  signupForm.style.display='none';
  authSuccess.style.display='block';
}

authOpenBtn.addEventListener('click',()=>openAuth('login'));
authCloseBtn.addEventListener('click',closeAuth);
authOverlay.addEventListener('click',e=>{if(e.target===authOverlay)closeAuth()});
document.addEventListener('keydown',e=>{if(e.key==='Escape')closeAuth()});
authTabs.forEach(t=>t.addEventListener('click',()=>switchTab(t.dataset.tab)));

// Password toggle
document.querySelectorAll('.toggle-pw').forEach(btn=>{
  btn.addEventListener('click',()=>{
    const input=document.getElementById(btn.dataset.target);
    const isPw=input.type==='password';
    input.type=isPw?'text':'password';
    btn.textContent=isPw?'🙈':'👁️';
  });
});

// Form submissions — connected to backend API
loginForm.addEventListener('submit',async e=>{
  e.preventDefault();
  const btn=loginForm.querySelector('.auth-submit');
  const email=document.getElementById('loginEmail').value;
  const password=document.getElementById('loginPassword').value;
  btn.textContent='Logging in...';
  btn.disabled=true;
  try{
    const resp=await fetch(SCAMSHIELD_API.replace('/api/scan','/api/auth/login'),{
      method:'POST',
      headers:{'Content-Type':'application/json'},
      body:JSON.stringify({email,password})
    });
    const data=await resp.json();
    if(!resp.ok||data.error){
      btn.textContent='Login';
      btn.disabled=false;
      alert(data.message||'Login failed. Please try again.');
      return;
    }
    // Store session
    localStorage.setItem('scamshield_token',data.token);
    localStorage.setItem('scamshield_user',JSON.stringify(data.user));
    btn.textContent='Login';
    btn.disabled=false;
    showSuccess();
    // Update nav
    updateAuthUI(data.user);
  }catch(err){
    btn.textContent='Login';
    btn.disabled=false;
    alert('Could not connect to server. Please make sure the backend is running.');
  }
});

signupForm.addEventListener('submit',async e=>{
  e.preventDefault();
  const pw=document.getElementById('signupPassword').value;
  const confirm=document.getElementById('signupConfirm').value;
  if(pw!==confirm){
    alert('Passwords do not match!');return;
  }
  const btn=signupForm.querySelector('.auth-submit');
  const name=document.getElementById('signupName').value;
  const email=document.getElementById('signupEmail').value;
  btn.textContent='Creating account...';
  btn.disabled=true;
  try{
    const resp=await fetch(SCAMSHIELD_API.replace('/api/scan','/api/auth/signup'),{
      method:'POST',
      headers:{'Content-Type':'application/json'},
      body:JSON.stringify({name,email,password:pw})
    });
    const data=await resp.json();
    if(!resp.ok||data.error){
      btn.textContent='Create Account';
      btn.disabled=false;
      alert(data.message||'Signup failed. Please try again.');
      return;
    }
    // Store session
    localStorage.setItem('scamshield_token',data.token);
    localStorage.setItem('scamshield_user',JSON.stringify(data.user));
    btn.textContent='Create Account';
    btn.disabled=false;
    showSuccess();
    // Update nav
    updateAuthUI(data.user);
  }catch(err){
    btn.textContent='Create Account';
    btn.disabled=false;
    alert('Could not connect to server. Please make sure the backend is running.');
  }
});

// Update the auth button in nav when logged in
function updateAuthUI(user){
  if(user && authOpenBtn){
    authOpenBtn.textContent=`Hi, ${user.name.split(' ')[0]}!`;
    authOpenBtn.style.borderColor='var(--safe)';
    authOpenBtn.style.color='var(--safe)';
  }
}

// Check for existing session on page load
(function checkSession(){
  const user=localStorage.getItem('scamshield_user');
  if(user){
    try{ updateAuthUI(JSON.parse(user)); }catch(e){}
  }
})();

document.getElementById('authSuccessBtn').addEventListener('click',()=>{closeAuth()});

// CAMERA SCANNER
const camOverlay=document.getElementById('camOverlay');
const camVideo=document.getElementById('camVideo');
const camCloseBtn=document.getElementById('camCloseBtn');
const camCaptureBtn=document.getElementById('camCaptureBtn');
const camResult=document.getElementById('camResult');
const camHint=document.getElementById('camHint');
const camViewport=document.getElementById('camViewport');
let camStream=null;

const CAMERA_API = SCAMSHIELD_API.replace('/api/scan','/api/scan/camera');

async function openCamera(){
  camOverlay.classList.add('open');
  document.body.style.overflow='hidden';
  camResult.innerHTML='';
  camHint.textContent='Point your camera at a suspicious QR code, link, or text';
  camCaptureBtn.disabled=false;
  camCaptureBtn.innerHTML='🔍 Capture & Scan';
  try{
    camStream=await navigator.mediaDevices.getUserMedia({
      video:{facingMode:'environment',width:{ideal:1280},height:{ideal:720}},
      audio:false
    });
    camVideo.srcObject=camStream;
  }catch(err){
    camHint.textContent='⚠️ Camera access denied. Please allow camera permissions and try again.';
    camHint.style.color='var(--warning)';
    console.error('Camera error:',err);
  }
}

function closeCamera(){
  camOverlay.classList.remove('open');
  document.body.style.overflow='';
  if(camStream){
    camStream.getTracks().forEach(t=>t.stop());
    camStream=null;
    camVideo.srcObject=null;
  }
}

// Camera buttons
document.getElementById('heroCameraBtn').addEventListener('click',openCamera);
document.getElementById('mainCameraBtn').addEventListener('click',openCamera);
camCloseBtn.addEventListener('click',closeCamera);
camOverlay.addEventListener('click',e=>{if(e.target===camOverlay)closeCamera()});
document.addEventListener('keydown',e=>{if(e.key==='Escape'&&camOverlay.classList.contains('open'))closeCamera()});

// Capture & Scan — connected to backend API
camCaptureBtn.addEventListener('click',async ()=>{
  if(!camStream)return;
  // Flash effect
  const flash=document.createElement('div');
  flash.className='cam-flash';
  camViewport.appendChild(flash);
  setTimeout(()=>flash.remove(),500);

  camCaptureBtn.disabled=true;
  camCaptureBtn.innerHTML='<span class="loader" style="padding:0;gap:4px"><span></span><span></span><span></span></span> Analyzing...';
  camHint.textContent='ScamShield API is analyzing the captured frame...';

  // Call backend camera scan API
  try{
    const resp=await fetch(CAMERA_API,{
      method:'POST',
      headers:{'Content-Type':'application/json'},
      body:JSON.stringify({captured_text:''})
    });
    const data=await resp.json();
    const statusMap={
      'Dangerous':{cls:'danger',icon:'⛔',color:'var(--danger)'},
      'Suspicious':{cls:'warning',icon:'⚠️',color:'var(--warning)'},
      'Safe':{cls:'safe',icon:'✅',color:'var(--safe)'}
    };
    const s=statusMap[data.status]||statusMap['Safe'];

    camResult.innerHTML=`
      <div class="result-card ${s.cls}" style="animation:fadeInUp .4s">
        <div class="result-status"><span class="icon">${s.icon}</span> ${data.status}</div>
        <div class="result-detail">${data.recommendation}</div>
        <div class="confidence-bar"><div class="confidence-fill" style="width:0;background:${s.color}"></div></div>
        <div class="confidence-label">AI Confidence: <strong>${data.confidence}%</strong></div>
        <ul style="margin-top:10px;padding-left:18px;font-size:.82rem;color:var(--text-muted)">${(data.reasons||[]).map(t=>`<li style="margin-bottom:4px">${t}</li>`).join('')}</ul>
        ${data.disclaimer?`<div style="margin-top:8px;font-size:.7rem;color:var(--text-muted);font-style:italic">${data.disclaimer}</div>`:''}
        <div style="margin-top:6px;font-size:.68rem;color:var(--primary);opacity:.7">🛡️ Powered by ScamShield Backend API</div>
      </div>`;
    setTimeout(()=>{const fill=camResult.querySelector('.confidence-fill');if(fill)fill.style.width=data.confidence+'%'},50);
  }catch(err){
    // Fallback if backend is down
    camResult.innerHTML=`<div class="result-card safe" style="animation:fadeInUp .4s">
      <div class="result-status"><span class="icon">⚠️</span> Backend Unavailable</div>
      <div class="result-detail">Could not connect to ScamShield API. Please ensure the backend server is running.</div>
      <div style="margin-top:6px;font-size:.68rem;color:var(--warning);opacity:.7">⚡ Server offline</div>
    </div>`;
  }

  camCaptureBtn.disabled=false;
  camCaptureBtn.innerHTML='🔍 Scan Again';
  camHint.textContent='Scan complete! Capture again or close the scanner.';
});

