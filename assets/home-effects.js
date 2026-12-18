/* Decorative effects remain local and never intercept page interaction. */
(()=>{
  'use strict';
  const preference=matchMedia('(prefers-reduced-motion: reduce)');
  const desktop=matchMedia('(min-width:681px) and (pointer:fine)');
  const toggle=document.querySelector('#motionToggle');
  const glow=document.querySelector('.pointer-glow');
  let saved='auto';
  try{saved=localStorage.getItem('olivia.motion.v1')||'auto'}catch{}
  let frame=0,x=0,y=0,targetX=0,targetY=0,seen=false;
  const reduced=()=>preference.matches||saved==='reduce';
  const stop=()=>{cancelAnimationFrame(frame);frame=0;glow.style.opacity='0';seen=false};
  function update(){
    const value=reduced();
    document.body.dataset.motionReduced=String(value);
    toggle.setAttribute('aria-pressed',String(value));
    toggle.textContent=value?'减少动画 · 已开启':'减少动画';
    toggle.disabled=preference.matches;
    toggle.title=preference.matches?'已遵循系统的减少动态效果设置':'保存这台浏览器的动画偏好';
    if(value||!desktop.matches)stop();
    window.dispatchEvent(new CustomEvent('olivia:motion',{detail:{reduced:value}}));
  }
  function draw(){
    frame=0;
    if(reduced()||!desktop.matches||document.hidden)return stop();
    x+=(targetX-x)*.16;y+=(targetY-y)*.16;
    glow.style.transform=`translate3d(${x-260}px,${y-260}px,0)`;
    if(Math.abs(targetX-x)+Math.abs(targetY-y)>.6)frame=requestAnimationFrame(draw);
  }
  document.addEventListener('pointermove',event=>{
    if(event.pointerType!=='mouse'||reduced()||!desktop.matches||document.hidden)return;
    targetX=event.clientX;targetY=event.clientY;
    if(!seen){x=targetX;y=targetY;seen=true}
    glow.style.opacity='1';
    if(!frame)frame=requestAnimationFrame(draw);
  },{passive:true});
  document.documentElement.addEventListener('pointerleave',stop);
  document.addEventListener('visibilitychange',()=>{
    document.body.dataset.pageHidden=String(document.hidden);
    if(document.hidden)stop();
  });
  toggle.addEventListener('click',()=>{
    saved=reduced()?'auto':'reduce';
    try{localStorage.setItem('olivia.motion.v1',saved)}catch{}
    update();
  });
  window.addEventListener('storage',event=>{if(event.key==='olivia.motion.v1'){saved=event.newValue||'auto';update()}});
  preference.addEventListener('change',update);
  desktop.addEventListener('change',update);
  update();
})();
