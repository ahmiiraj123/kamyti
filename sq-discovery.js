(()=>{
 const section=document.getElementById('sq-product-discovery');if(!section)return;
 const list=section.querySelector('.sq-disc-list'),exclude=section.dataset.exclude||'';
 const endpoint='https://www.softqira.com/api/discover-products?exclude='+encodeURIComponent(exclude);
 let started=false;
 const safe=(i)=>{if(!i||typeof i.id!=='string'||!/^[a-z0-9-]{1,100}$/.test(i.id)||i.id===exclude||typeof i.name!=='string'||typeof i.category!=='string'||typeof i.href!=='string')return false;try{const u=new URL(i.href);return u.protocol==='https:'&&!u.port&&!u.username&&!u.password&&!u.search&&!u.hash&&((u.hostname===i.id+'.softqira.com'&&u.pathname==='/')||(u.hostname==='www.softqira.com'&&/^\/tools\/[a-z0-9-]+\/?$/.test(u.pathname)));}catch{return false}};
 async function load(){if(started)return;started=true;const abort=new AbortController(),timer=setTimeout(()=>abort.abort(),6500);try{
 const response=await fetch(endpoint,{credentials:'omit',cache:'no-store',referrerPolicy:'no-referrer',signal:abort.signal});if(!response.ok)return;const body=await response.json();if(!Array.isArray(body.items))return;
 const fragment=document.createDocumentFragment(),seen=new Set();for(const item of body.items.filter(safe).slice(0,3)){if(seen.has(item.id))continue;seen.add(item.id);const li=document.createElement('li'),anchor=document.createElement('a'),text=document.createElement('span'),title=document.createElement('strong'),detail=document.createElement('small'),arrow=document.createElement('span');anchor.className='sq-disc-link';anchor.href=item.href;anchor.rel='noreferrer';title.textContent=item.name.slice(0,120);detail.textContent=item.category.slice(0,80);arrow.textContent='→';arrow.setAttribute('aria-hidden','true');text.append(title,detail);anchor.append(text,arrow);li.append(anchor);fragment.append(li)}list.replaceChildren(fragment);
 }catch{}finally{clearTimeout(timer)}}
 if('IntersectionObserver' in window){const observer=new IntersectionObserver(entries=>{if(entries.some(e=>e.isIntersecting)){observer.disconnect();load()}},{rootMargin:'160px'});observer.observe(section)}else load();
})();