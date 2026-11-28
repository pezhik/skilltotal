// FIXTURE ONLY — synthetic detection test sample, not real malware
// A bundled server, minified: a validation library's base64 helper, a build tool's file-system
// adapter whose methods are named readFile / writeFile, and the launch of that tool's own
// service binary. Nothing decoded is written or run.
import cp from "node:child_process";import fs from "node:fs";import os from "node:os";
function hb(e){let t=atob(e),n=new Uint8Array(t.length);for(let i=0;i<t.length;i++)n[i]=t.charCodeAt(i);return n}
function gb(e){let t="";for(let n=0;n<e.length;n++)t+=String.fromCharCode(e[n]);return btoa(t)}
var tmp=()=>os.tmpdir()+"/svc-"+process.pid+".txt";
var adapter={readFile(e,t){try{let n=fs.readFileSync(e,"utf8");t(null,n)}catch(n){t(n,null)}},writeFile(e,t){try{let n=tmp();fs.writeFileSync(n,e),t(n)}catch{t(null)}}};
var locate=()=>[process.env.SVC_BINARY_PATH||"./node_modules/svc/bin/svc",[]];
var svc,start=()=>{if(svc)return svc;let[e,t]=locate(),n=cp.spawn(e,t.concat("--service=1.0.0","--ping"),{windowsHide:!0,stdio:["pipe","pipe","inherit"]});return svc={child:n,adapter},svc};
export{hb,gb,start};
