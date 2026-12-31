import fs from 'node:fs/promises';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
const root=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'..');
export const publicFiles=['index.html','about.html','privacy.html','contact.html','app.html','kamyti.html','profile.html','app.js','central-session.js','app.css','liquid-glass.css','icon.svg','manifest.webmanifest','sw.js','jspdf.umd.min.js','marketing.css','marketing-entry.js','marketing-session.js','social-preview.png','robots.txt','sitemap.xml','_headers','sq-discovery.css','sq-discovery.js'];
export async function buildPublic(out=path.join(root,'dist-kamyti')){
 await fs.mkdir(out,{recursive:true});
 for(const file of publicFiles)await fs.copyFile(path.join(root,file),path.join(out,file));
 return out;
}
if(process.argv[1]&&path.resolve(process.argv[1])===fileURLToPath(import.meta.url))await buildPublic();
