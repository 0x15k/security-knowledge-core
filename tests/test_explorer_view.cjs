const {test} = require("node:test");
const assert = require("node:assert/strict");
const {collapse,miniTransform,fit} = require("../security_knowledge_core/explorer_assets/explorer_graph.js");
test("family clusters count only supplied assertions, including distinct provenance",()=>{
 const nodes=[{id:"CWE-1"},{id:"CWE-2"},{id:"MASWE-1"}];
 const edges=[{from:"CWE-1",to:"CWE-2",asserted_by:"CWE-1"},
 {from:"CWE-1",to:"MASWE-1",asserted_by:"CWE-1"},
 {from:"CWE-1",to:"MASWE-1",asserted_by:"MASWE-1"},
 {from:"MASWE-1",to:"CWE-2",asserted_by:"MASWE-1"},
 {from:"CWE-1",to:"MISSING-1"}];
 const before=JSON.stringify({nodes,edges});
 const result=collapse(nodes,edges);
 assert.deepEqual(result.nodes.map(n=>[n.id,n.count,n.internal]),[["CWE",2,1],["MASWE",1,0]]);
 assert.deepEqual(result.edges,[{from:"CWE",to:"MASWE",count:2},{from:"MASWE",to:"CWE",count:1}]);
 assert.equal(JSON.stringify({nodes,edges}),before);
 assert.deepEqual(collapse([],edges),{nodes:[],edges:[]});
});
test("minimap projection covers off-screen points and keeps camera rectangle",()=>{
 const transform=miniTransform([{x:-400,y:200},{x:900,y:-70}],140,88,500,400);
 for(const p of [{x:-400,y:200},{x:900,y:-70},{x:0,y:0},{x:500,y:400}]){
  const x=transform.x+p.x*transform.scale,y=transform.y+p.y*transform.scale;
  assert(x>=0&&x<=140&&y>=0&&y<=88);
 }
 assert(transform.scale>0);
});
test("camera fit returns finite bounded scale, center and empty fallback",()=>{
 assert.deepEqual(fit([],500,400),{scale:1,x:0,y:0});
 assert.deepEqual(fit([{x:100,y:100},{x:300,y:300}],500,400),{scale:1.52,x:200,y:200});
 const single=fit([{x:5,y:8}],500,400);
 assert.equal(single.scale,4);assert.equal(single.x,5);assert.equal(single.y,8);
});
test("UI wiring: family navigation, cluster toggle, depth, minimap and idle rendering", async()=>{
 const vm=require("node:vm"),fs=require("node:fs"),path=require("node:path");
 const assets=path.join(__dirname,"../security_knowledge_core/explorer_assets");
 const listeners=new Map(),elements=new Map(),frames=[],intervals=[];
 const ctx=new Proxy({}, {get:(_t,k)=>k==="createRadialGradient"||k==="createLinearGradient"?()=>({addColorStop(){}}):()=>{}});
 function make(tag){
  return {tag,children:[],style:{},value:tag==="select"?"2":"",clientWidth:140,clientHeight:88,
   append(...x){this.children.push(...x)},replaceChildren(...x){this.children=x},
   addEventListener(k,fn){listeners.set(this.id+":"+k,fn)},setAttribute(k,v){this[k]=v},
   getContext(){return ctx},getBoundingClientRect(){return {width:800,height:500,left:0,top:0}},
   setPointerCapture(){},click(){this.onclick?.()}};
 }
 const doc={hidden:false,getElementById(id){if(!elements.has(id)){const e=make(id==="depth"?"select":"div");e.id=id;elements.set(id,e);}return elements.get(id);},
  createElement:make,addEventListener(){},querySelector(){return make("div")}};
 const nodes=[{id:"CWE-1",kind:"weakness",degree:1,title:"A"},{id:"MASWE-1",kind:"weakness",degree:1,title:"B"}];
 const data={status:"ok",center:null,nodes,edges:[{from:"CWE-1",to:"MASWE-1",relation:"maps",asserted_by:"MASWE-1"}],inventory:{CWE:1,MASWE:1},truncated:false};
 const requests=[];let currentGeneration="one";
 const sandbox={document:doc,URL,Blob,location:{origin:"http://127.0.0.1:8765"},
  matchMedia:()=>({matches:true,addEventListener(){}}),devicePixelRatio:1,
  ResizeObserver:class{observe(){}},requestAnimationFrame:fn=>frames.push(fn),setTimeout,
  setInterval:fn=>intervals.push(fn),
  fetch:async url=>{requests.push(String(url));let payload;
   if(url.pathname.endsWith("capabilities"))payload={search_modes:["lexical"]};
   else if(url.pathname.endsWith("/v1/knowledge/status"))payload={generation:currentGeneration,last_run_status:"ok",adoption_error:null};
   else if(url.pathname.includes("/references/"))payload={record:{identifier:"CWE-1",title:"A",kind:"weakness",source:{name:"fixture"}}};
   else if(url.pathname.endsWith("/search"))payload={hits:[{record:{identifier:"CWE-1",title:"A",kind:"weakness"}}]};
   else if(url.searchParams.get("center")==="CWE-999")payload={status:"not_found",center:"CWE-999",nodes:[],edges:[]};
   else if(url.searchParams.has("family"))payload={...data,family:url.searchParams.get("family"),nodes:[nodes[0]],edges:[]};
   else payload={...data,center:url.searchParams.get("center")};
   return {ok:payload.status!=="not_found",status:payload.status==="not_found"?404:200,json:async()=>payload};}};
 vm.createContext(sandbox);
 for(const f of ["explorer_graph.js","explorer.js"])vm.runInContext(fs.readFileSync(path.join(assets,f),"utf8"),sandbox);
 await new Promise(resolve=>setImmediate(resolve));
 const run=s=>vm.runInContext(s,sandbox);
 assert.equal(run("scene.nodes.length"),2);
 doc.getElementById("trail-start").click();
 assert.match(doc.getElementById("trail-prompt").textContent,/Select CWE-1/);
 await run('inspect("CWE-1")');
 assert.match(doc.getElementById("trail-prompt").textContent,/MASWE-1/);
 await run('inspect("MASWE-1")');
 assert.match(doc.getElementById("trail-prompt").textContent,/Trail complete/);
 doc.getElementById("hide-all-sources").click();
 assert.equal(run("scene.nodes.length"),0);
 assert.equal(doc.getElementById("empty-graph").hidden,false);
 assert.equal(run("trail"),null);
 doc.getElementById("restore-families").click();
 assert.equal(run("scene.nodes.length"),2);
 assert.equal(doc.getElementById("empty-graph").hidden,true);
 assert.equal(run("spinning"),false);
 const frame=frames.shift();frame(16);
 assert.equal(run("dirty"),false);
 doc.getElementById("clusters").click();
 assert.equal(run("clustered"),true);
 assert.equal(run("scene.nodes[0].kind"),"cluster");
 frames.shift()(32);
 assert(run("miniMap.scale")>0);
 listeners.get("minimap:click")({clientX:20,clientY:20});
 assert.equal(run("dirty"),true);
 let familyButton=doc.getElementById("sources").children[0].children[1];familyButton.click();
 await new Promise(resolve=>setImmediate(resolve));
 assert.equal(run("clustered"),false);
 assert.equal(run("scene.nodes.length"),1);
 assert(requests.some(s=>s.includes("family=CWE")));
 doc.getElementById("show-all-sources").click();
 await new Promise(resolve=>setImmediate(resolve));
 assert.equal(run("scene.nodes.length"),2);
 assert.equal(run("graph.family||null"),null);
 await run('loadGraph("CWE-1")');
 assert(requests.some(s=>s.includes("center=CWE-1")&&s.includes("depth=2")));
 const submit=listeners.get("search:submit");
 const query=doc.getElementById("query");
 query.value="  attack-t1059  ";
 await submit({preventDefault(){}});
 assert.equal(doc.getElementById("view-name").textContent,"ATTACK-T1059");
 assert(requests.some(s=>s.includes("center=ATTACK-T1059")));
 assert(!requests.some(s=>s.includes("/v1/search")));
 query.value="CWE-999";
 await submit({preventDefault(){}});
 assert.match(doc.getElementById("status").textContent,/not found/i);
 assert(!requests.some(s=>s.includes("/v1/references/CWE-999")));
 query.value="buffer overflow";
 await submit({preventDefault(){}});
 assert(requests.some(s=>s.includes("/v1/search?q=buffer+overflow")));
 currentGeneration="two";
 intervals[0]();
 await new Promise(resolve=>setImmediate(resolve));
 await new Promise(resolve=>setImmediate(resolve));
 assert.equal(run("generationId"),"two");
 assert.match(doc.getElementById("status").textContent,/updated from a verified generation/);
 assert.equal(doc.getElementById("knowledge-state").textContent,"Knowledge current · Read-only");

});
