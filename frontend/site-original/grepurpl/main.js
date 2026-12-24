const $=s=>document.querySelector(s), say=t=>{$('.msg').textContent=t};
const io=new IntersectionObserver(es=>es.forEach(e=>{if(e.isIntersecting){e.target.classList.add('on');io.unobserve(e.target)}}),{threshold:.1});
document.querySelectorAll('.reveal').forEach(el=>io.observe(el));
$('#menu')?.addEventListener('click',()=>$('.links').classList.toggle('open'));
$('.scan')?.addEventListener('submit',e=>{e.preventDefault();
  const ok=/^https:\/\/github\.com\/[\w.-]+\/[\w.-]+\/?$/.test($('#repo').value.trim());
  say(ok?'Repository link accepted. Scanning is not connected yet.':'Paste a link like https://github.com/owner/repo');});
$('#zip')?.addEventListener('change',e=>e.target.files[0]&&say(e.target.files[0].name+' selected. Upload is not connected yet.'));
$('#login')?.addEventListener('submit',e=>{e.preventDefault();say('Sign-in is not connected yet.')});
document.querySelectorAll('[data-oauth]').forEach(b=>b.onclick=()=>say(b.dataset.oauth+' sign-in is not connected yet.'));
const box=$('dialog');
document.querySelectorAll('.shot').forEach(i=>i.onclick=()=>{box.firstElementChild.src=i.src;box.firstElementChild.alt=i.alt;box.showModal()});
box?.addEventListener('click',()=>box.close());

const head=$('header');const onS=()=>head?.classList.toggle('scrolled',scrollY>40);addEventListener('scroll',onS,{passive:true});onS();
/* démo de scan : dépôt fictif, à remplacer */
const term=$('#term'),LINES=[['$ grepurpl scan github.com/acme-demo/shop-api'],['mapping 214 files, 18 dependencies'],['CRITICAL SQL injection  src/auth/login.py:42','hi'],['exploit confirmed: session opened','hi'],['fix proposed: pull request #12'],['retest passed, exploit blocked (example)','good']];
let timers=[];function demo(){timers.forEach(clearTimeout);term.replaceChildren();const pets=document.querySelectorAll('.hero .pet');
 LINES.forEach(([t,c],i)=>timers.push(setTimeout(()=>{const d=document.createElement('div');d.textContent=t;d.className=c||'';term.append(d);
  const p=pets[i%4],r=p.getBoundingClientRect();p.classList.add('react');p.dispatchEvent(new PointerEvent('pointermove',{clientX:r.x+r.width/2,clientY:r.y+r.height/3}));
  timers.push(setTimeout(()=>{p.classList.remove('react');p.dispatchEvent(new PointerEvent('pointerleave'))},700))},500+i*850)))}
if(term){demo();$('.scan').addEventListener('submit',demo)}
