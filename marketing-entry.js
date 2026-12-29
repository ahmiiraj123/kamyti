/* Public landing is static. Only legacy app links/callbacks and installed-app launches
 * enter the existing application; no session inspection or network request occurs here. */
(function(){
  'use strict';
  function appEntryTarget(href,standalone){
    const source=new URL(href),params=source.searchParams;
    const callback=params.has('state')&&(params.has('code')||params.has('error'));
    const oldLink=params.has('join')||params.has('share')||['#committees','#admin'].includes(source.hash);
    if(!callback&&!oldLink&&(!standalone||params.get('public')==='1'))return null;
    const target=new URL('app.html',source);
    target.search=source.search;target.hash=source.hash;
    return target.href;
  }
  if(typeof module==='object'&&module.exports)module.exports={appEntryTarget};
  if(typeof window==='undefined')return;
  const standalone=window.matchMedia?.('(display-mode: standalone)').matches===true||window.navigator.standalone===true;
  const target=appEntryTarget(window.location.href,standalone);
  if(target)window.location.replace(target);
})();
