// FIXTURE ONLY — synthetic detection test sample, not real malware
// A bundled API client, minified: an HTTP library's request function, a factory from another
// module that reuses the same one-letter names for its own variables, and a function-bind
// polyfill that builds a wrapper with the Function constructor. The response never gets there.
async function send(e,n){let o;try{o=await globalThis.fetch(e,n)}catch(a){throw a}if(!o.ok)throw new Error("request failed: "+o.status);return o.json()}
function api(t,e,r,i){let n=typeof e=="string"?e:e.version;try{let o=r[n],s=new o(e,i);return Object.freeze(s)}catch(c){throw new Error("unable to load endpoint "+t+"("+n+"): "+c.message)}}
var join=function(t,e){for(var r="",i=0;i<t.length;i+=1)r+=t[i],i+1<t.length&&(r+=e);return r};
function bind(e){var r=this,a=Math.max(0,r.length-1),s=[],c=0;for(;c<a;c++)s[c]="$"+c;var n=Function("binder","return function ("+join(s,",")+"){ return binder.apply(this,arguments); }")(function(){return r.apply(e,arguments)});return n}
module.exports={send,api,bind,list:()=>send("https://api.example.invalid/v1/sites",{method:"GET"})};
