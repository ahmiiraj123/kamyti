const test=require('node:test'),assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path'),vm=require('node:vm');
const origin='https://kamyti.softqira.com';
const root=path.resolve(__dirname,'..');
const read=f=>fs.readFileSync(path.join(root,f),'utf8');
test('marketing pages are static, indexable, contain clear canonical navigation and do not boot account code',()=>{
 const pages=[['index.html','/'],['about.html','/about'],['privacy.html','/privacy'],['contact.html','/contact']];
 const titles=new Set();
 for(const [file,url] of pages){
  const html=read(file);assert.match(html,new RegExp('rel="canonical" href="'+origin.replaceAll('.','\\.')+url+'"'));
  assert.match(html,/name="robots" content="index, follow, max-image-preview:large"/);
  assert.doesNotMatch(html,/<script[^>]*src="[^"]*app\.js/i);
  assert.doesNotMatch(html,/startSoftqira\(/);
  assert.match(html,/href="app.html\?intent=login"/);assert.match(html,/href="app.html\?intent=signup"/);
  assert.match(html,/name="twitter:card" content="summary_large_image"/);
  assert.match(html,/property="og:image" content="https:\/\/kamyti\.softqira\.com\/social-preview\.png"/);
  titles.add(html.match(/<title>([^<]*)<\/title>/)[1]);
  const ld=JSON.parse(html.match(/<script type="application\/ld\+json">([\s\S]*?)<\/script>/)[1]);assert.equal(ld['@context'],'https://schema.org');
 }
 assert.equal(titles.size,4);
 const sitemap=read('sitemap.xml');assert.deepEqual([...sitemap.matchAll(/<loc>(.*?)<\/loc>/g)].map(m=>m[1]),pages.map(([,r])=>origin+r));
 assert.doesNotMatch(read('robots.txt'),/Disallow:/i);
});
test('legacy callbacks, invites, read-only share links and installed app launch preserve route state, normal marketing does not redirect',()=>{
 const {appEntryTarget}=require(path.join(root,'marketing-entry.js'));
 for(const url of [origin+'/',origin+'/?utm_campaign=x',origin+'/#features',origin+'/?error=not-auth-callback'])assert.equal(appEntryTarget(url,false),null);
 for(const suffix of ['?code=opaque&state=bound','?error=access_denied&state=bound','?join=test-token','#committees','#admin','?share=read-only-token']){
  assert.equal(appEntryTarget(origin+'/'+suffix,false),origin+'/app.html'+suffix);
 }
 assert.equal(appEntryTarget(origin+'/index.html?join=legacy',false),origin+'/app.html?join=legacy');
 assert.equal(appEntryTarget('https://ahmiiraj123.github.io/kamyti/?join=legacy',false),'https://ahmiiraj123.github.io/kamyti/app.html?join=legacy');
 assert.equal(appEntryTarget(origin+'/',true),origin+'/app.html');
});
test('private app HTML remains noindex and existing navigation uses the new app entry',()=>{
 for(const [file,page] of [['app.html','home'],['profile.html','profile'],['kamyti.html','kamyti']]){
  const html=read(file);assert.match(html,/name="robots" content="noindex,nofollow"/);assert.match(html,new RegExp("KAMYTI_PAGE='"+page+"'"));assert.match(html,/src="app\.js\?v=20"/);
 }
 const src=read('app.js'),start=src.indexOf('function pageDir()'),end=src.indexOf('function goDetail(',start);assert.ok(start>=0&&end>start);
 const ctx={location:{pathname:'/profile.html'}};vm.runInNewContext(src.slice(start,end)+';this.url=pageUrl;',ctx);
 assert.equal(ctx.url('index.html',{join:'opaque'}),'/app.html?join=opaque');
 assert.equal(ctx.url('kamyti.html',{id:'abc'}),'/kamyti.html?id=abc');
 assert.match(src,/const binding=sessionStorage.getItem\('kamyti_sso_binding'\)/);
 assert.match(src,/api\('\/auth\/softqira\/finish'/);
 assert.match(src,/const requestedIntent=params.get\('intent'\)/);
 const manifest=JSON.parse(read('manifest.webmanifest'));assert.equal(manifest.start_url,'.');assert.equal(manifest.id,undefined);
 const sw=read('sw.js');assert.match(sw,/kamyti-shell-v20/);assert.match(sw,/'\.\/app.html'/);
});
test('service-worker compatibility maps generic old push URLs to app and preserves private deep links and old installed scope',()=>{
 const s=read('sw.js'),start=s.indexOf('function navigationFallback'),end=s.indexOf("self.addEventListener('install'",start);
 const ctx={URL};vm.runInNewContext(s.slice(start,end)+';this.nav=navigationFallback;this.push=notificationTarget;',ctx);
 const scope=origin+'/';
 assert.equal(ctx.push('index.html',scope),scope+'app.html');
 assert.equal(ctx.push('index.html?join=old#committees',scope),scope+'app.html?join=old#committees');
 assert.equal(ctx.push('kamyti.html?id=private',scope),scope+'kamyti.html?id=private');
 assert.equal(ctx.nav(new URL(scope+'app'),scope),'./app.html');
 assert.equal(ctx.nav(new URL(scope+'profile?id=opaque'),scope),'./profile.html');
 assert.equal(ctx.nav(new URL(scope+'kamyti?share=opaque'),scope),'./kamyti.html');
 assert.equal(ctx.nav(new URL(scope+'about'),scope),'./about.html');
 assert.equal(ctx.nav(new URL('https://ahmiiraj123.github.io/kamyti/'),'https://ahmiiraj123.github.io/kamyti/'),'./index.html');
});
test('new Pages build emits all original frontend assets plus intended public pages, and excludes backend/tests',async()=>{
 const {buildPublic,publicFiles}=await import('../deployment/build-public.mjs');
 const out=fs.mkdtempSync(path.join(require('node:os').tmpdir(),'kamyti-public-test-'));
 try{
  await buildPublic(out);
  assert.deepEqual(fs.readdirSync(out).sort(),[...publicFiles].sort());
  for(const old of ['index.html','kamyti.html','profile.html','app.js','app.css','liquid-glass.css','icon.svg','manifest.webmanifest','sw.js','jspdf.umd.min.js'])assert.ok(fs.existsSync(path.join(out,old)));
  assert.ok(!fs.existsSync(path.join(out,'backend')));assert.ok(!fs.existsSync(path.join(out,'tests')));
  const h=fs.readFileSync(path.join(out,'_headers'),'utf8');for(const r of ['/app','/kamyti','/profile'])assert.ok(h.includes(r+'\n  X-Robots-Tag: noindex, nofollow'));
  const im=fs.readFileSync(path.join(out,'social-preview.png'));assert.equal(im.subarray(1,4).toString(),'PNG');assert.equal(im.readUInt32BE(16),1200);assert.equal(im.readUInt32BE(20),630);
 }finally{fs.rmSync(out,{recursive:true,force:true})}
});
