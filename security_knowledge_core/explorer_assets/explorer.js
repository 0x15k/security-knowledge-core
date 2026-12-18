"use strict";
const $ = id => document.getElementById(id);
const canvas = $("universe"), ctx = canvas.getContext("2d");
const palette = ["#38bdf8","#f472b6","#a78bfa","#fbbf24","#34d399","#fb7185","#60a5fa","#f97316"];
const hash = s => [...s].reduce((h,c)=>Math.imul(h^c.charCodeAt(0),16777619)>>>0,2166136261);
const family = n => n.family||n.id.split("-")[0];
const groupColors = new Map();
const color = n => groupColors.get(family(n))||palette[hash(family(n))%palette.length];
let graph={nodes:[],edges:[]},positions=new Map(),projected=[],selected=null,hidden=new Set(),searchResults=null;
let trail=null,trailIndex=0;
let gpu=null,gpuAvailable=false,gpuRequest=0,advisoryAvailable=false;
let clustered=false,scene={nodes:[],edges:[]},scenePositions=new Map(),dirty=true,miniMap=null;
let width=0,height=0,yaw=-.3,pitch=.18,zoom=1,panX=0,panY=0,flat=false;
const reduced=matchMedia("(prefers-reduced-motion: reduce)");
let spinning=!reduced.matches,drag=null,graphRequest=0,detailRequest=0,searchRequest=0,lastTime=0;
const status = s => {$("status").textContent=s;};
function element(tag,text,cls){const el=document.createElement(tag);if(text!=null)el.textContent=text;if(cls)el.className=cls;return el;}
async function get(path,params={},allowNotFound=false){
 const url=new URL(path,location.origin);Object.entries(params).forEach(([k,v])=>url.searchParams.set(k,v));
 const res=await fetch(url,{cache:"no-store"});const data=await res.json();
 if(!res.ok&&!(allowNotFound&&res.status===404&&data.status==="not_found"))throw Error(data.error||data.status||("HTTP "+res.status));return data;
}
function visible(){return graph.nodes.filter(n=>!hidden.has(family(n)));}
function layout(nodes,edges){
 const p=new Map(), groups=[...new Set(nodes.map(family))].sort();
 for(const n of nodes){const i=groups.indexOf(family(n)),a=i*2*Math.PI/groups.length,h=hash(n.id),b=(h%360)*Math.PI/180,r=35+(h%49);
 p.set(n.id,{x:Math.cos(a)*130+Math.cos(b)*r,y:Math.sin(a)*95+Math.sin(b)*r,z:((h>>>9)%180)-90});}
 const links=[...new Map(edges.map(e=>[[e.from,e.to].sort().join("|"),e])).values()];
 // Small, bounded force relaxation in three dimensions, not semantic distance.
 for(let t=0;t<65;t++){
  for(let i=0;i<nodes.length;i++)for(let j=i+1;j<nodes.length;j++){const a=p.get(nodes[i].id),b=p.get(nodes[j].id),x=a.x-b.x,y=a.y-b.y,z=a.z-b.z,d=Math.max(4,Math.hypot(x,y,z)),f=Math.min(2,500/(d*d));a.x+=x/d*f;a.y+=y/d*f;a.z+=z/d*f;b.x-=x/d*f;b.y-=y/d*f;b.z-=z/d*f;}
  for(const e of links){const a=p.get(e.from),b=p.get(e.to);if(!a||!b)continue;const x=b.x-a.x,y=b.y-a.y,z=b.z-a.z,d=Math.max(1,Math.hypot(x,y,z)),f=(d-58)*.022;a.x+=x/d*f;a.y+=y/d*f;a.z+=z/d*f;b.x-=x/d*f;b.y-=y/d*f;b.z-=z/d*f;}
  for(const a of p.values()){a.x*=.993;a.y*=.993;a.z*=.993;}
 }
 return p;
}
function refreshScene(){
 const nodes=visible(),ids=new Set(nodes.map(n=>n.id)),edges=graph.edges.filter(e=>ids.has(e.from)&&ids.has(e.to));
 if(trail&&(!ids.has(trail.edge.from)||!ids.has(trail.edge.to))){trail=null;renderTrail();}
 if(clustered&&graph.catalog_summary){
  const n=graph.catalog_summary.nodes.filter(n=>!hidden.has(n.id)),ids=new Set(n.map(n=>n.id));
  scene={nodes:n,edges:graph.catalog_summary.edges.filter(e=>ids.has(e.from)&&ids.has(e.to))};
 }else scene=clustered?ExplorerGraph.collapse(nodes,edges):{nodes,edges};
 scenePositions=clustered?layout(scene.nodes,scene.edges):positions;
 dirty=true;
}
function renderSources(){
 const box=$("sources");box.replaceChildren();
 const groups=new Map();for(const n of graph.nodes)groups.set(family(n),(groups.get(family(n))||0)+1);
 const inventory=graph.inventory||Object.fromEntries(groups);
 for(const [name,total] of Object.entries(inventory).sort()){
  const row=element("div",null,"source"),check=element("input");check.type="checkbox";check.checked=!hidden.has(name)&&groups.has(name);check.disabled=!groups.has(name);check.setAttribute("aria-label","Show "+name+" in graph");
  check.addEventListener("change",()=>{if(check.checked)hidden.delete(name);else hidden.add(name);renderItems();renderCounts();refreshScene();});
  const sw=element("i",null,"swatch");sw.style.backgroundColor=groupColors.get(name);
  const button=element("button",null,"family-button");button.append(sw,element("span",name));button.onclick=()=>loadGraph(null,name);if(graph.schema_version==="knowledge-explorer-advisory/v1"&&(name==="CVE"||name==="OSV"))button.disabled=true;
  const count=element("span",null,"family-count");count.append(element("strong",(groups.get(name)||0)+" shown"),element("small",total+" indexed"));
  row.append(check,button,count);box.append(row);
 }
}
function renderItems(){
 const box=$("items");box.replaceChildren();
 const list=searchResults||visible();
 for(const n of list){const btn=element("button",null,"item"+(selected===n.id?" active":""));btn.append(element("strong",n.id),element("small",n.title||n.kind||"Reference"));
 btn.addEventListener("click",()=>searchResults?loadGraph(n.id):inspect(n.id));box.append(btn);}
 if(!list.length)box.append(element("p","No matching references.","muted"));
}
function setFamiliesVisible(show){
 if(show&&(graph.center||graph.family)){loadGraph();return;}
 hidden=show?new Set():new Set(graph.nodes.map(family));
 renderSources();renderItems();renderCounts();refreshScene();
}
$("show-all-sources").onclick=()=>setFamiliesVisible(true);
$("hide-all-sources").onclick=()=>setFamiliesVisible(false);
$("restore-families").onclick=()=>setFamiliesVisible(true);
function renderCounts(){const shown=new Set(visible().map(n=>n.id));const count=graph.edges.filter(e=>shown.has(e.from)&&shown.has(e.to)).length;
 $("empty-graph").hidden=shown.size!==0||graph.nodes.length===0;
 if(clustered&&graph.catalog_summary){
  const groups=graph.catalog_summary.nodes.filter(n=>!hidden.has(n.id)),ids=new Set(groups.map(n=>n.id));
  const total=groups.reduce((sum,n)=>sum+n.count,0),internal=groups.reduce((sum,n)=>sum+n.internal,0);
  const cross=graph.catalog_summary.edges.filter(e=>ids.has(e.from)&&ids.has(e.to)).reduce((sum,e)=>sum+e.count,0);
  $("counts").textContent=total.toLocaleString("en-US")+" references · "+(internal+cross).toLocaleString("en-US")+" assertions · catalog summary";
 }else $("counts").textContent=shown.size+" nodes shown · "+count+" documented assertions"+(graph.truncated?" · sampled view":"");
 $("export").textContent=clustered&&graph.catalog_summary?"Export sample JSON":"Export JSON";}
function reset(){yaw=-.3;pitch=.18;zoom=1;panX=0;panY=0;dirty=true;}
async function loadGraph(center=null,familyFilter=null){
 const token=++graphRequest;++searchRequest;++detailRequest;searchResults=null;status("Loading graph…");
 try{
 const isAdvisory=center&&/^CVE-[0-9]{4}-[0-9]{4,}$/.test(center);
 if(isAdvisory&&!advisoryAvailable)throw Error("Configure an existing public observation database with --observations-db.");
 if(isAdvisory&&Number($("depth").value)>5)$("depth").value="5";
 const limit=Number($("node-limit").value)||80;
 const data=isAdvisory?await get("/v1/explorer/advisory",{identifier:center,limit,depth:$("depth").value}):
 await get("/v1/explorer/graph",center?{center,limit,depth:$("depth").value}:familyFilter?{family:familyFilter,limit}:{limit},Boolean(center));if(token!==graphRequest)return;
 graph=data;trail=null;renderTrail();$("catalog-heading").textContent=isAdvisory?"Context families":"Catalog families";if(center||familyFilter){clustered=false;clusterButton();}groupColors.clear();Object.keys(data.inventory||Object.fromEntries(data.nodes.map(n=>[family(n),true]))).sort().forEach((name,i)=>groupColors.set(name,palette[i%palette.length]));positions=layout(data.nodes,data.edges);hidden.clear();selected=null;reset();refreshScene();if(center)fitCamera();renderSources();renderItems();renderCounts();
 $("view-name").textContent=center||familyFilter||"Universe";
 if(center&&!isAdvisory&&data.status==="not_found"){
  const message="Reference not found in the local catalog.";
  status(message);$("details").replaceChildren(element("p",message,"muted"));return true;
 }
 status("");if(center)inspect(center);else $("details").replaceChildren(element("p","Select a node to inspect its reference and documented relationships.","muted"));
 return true;
 }catch(e){if(token===graphRequest)status("Graph unavailable: "+e.message);return false;}
}
function addField(box,label,value){if(value==null||value==="")return;box.append(element("div",label,"detail-label"),element("div",String(value),"detail-value"));}
const relationGuide={
 related_weakness:"The source lists this weakness alongside the attack pattern. It does not establish that a product is affected.",
 taxonomy_mapping:"The source maps one catalog entry to another taxonomy. This is classification, not evidence of an incident.",
 maps_to_cwe:"The source maps this reference to a CWE weakness category. It does not identify a vulnerable product.",
 maps_to_control:"The source directly associates this weakness or test with a security control. It is not proof that a product satisfies the control.",
 evaluates:"The source connects a test and a weakness it evaluates. A test reference is not a test result.",
 has_test:"The source lists a test for this reference. No test execution is implied.",
 mitigated_by:"The source points to mitigation guidance. It does not establish that a mitigation was applied.",
 mitigates:"The source links guidance to a weakness it addresses. It does not establish effectiveness in a specific product.",
 covered_by:"The source connects this reference to coverage guidance. Coverage is not a measured result.",
 demonstrates:"The source connects a demonstration to this reference. It is not evidence of a real incident.",
 has_demo:"The source lists a demonstration for this reference. It is not evidence of a real incident.",
 references_best_practice:"The source test names this best-practice document. It does not establish that a product follows it."
};
function relationshipRow(e,id){
 const other=e.from===id?e.to:e.from,row=element("div",null,"rel"),head=element("div",null,"rel-head"),button=element("button",other);
 button.onclick=()=>inspect(other);
 head.append(element("span",String(e.relation).replaceAll("_"," ")),button);
 const evidence=element("details",null,"relation-evidence");
 evidence.append(element("summary","Meaning & provenance"),element("p",relationGuide[e.relation]||"This link is a source assertion, not a similarity score or a product finding."));
 if(e.source?.name) evidence.append(element("p","Source: "+e.source.name+(e.source.revision?" · revision "+e.source.revision:"")));
 else if(e.source_id)evidence.append(element("p","Observation source: "+e.source_id));
 if(e.asserted_by)evidence.append(element("p","Asserted by: "+e.asserted_by));
 if(e.observation_sha256)evidence.append(element("p","Observation SHA-256: "+e.observation_sha256));
 if(e.source?.uri){try{const url=new URL(e.source.uri);if(url.protocol==="https:"){const link=element("a","Source ↗");link.href=url.href;link.target="_blank";link.rel="noopener noreferrer";evidence.append(link);}}catch{}}
 row.append(head,element("small",e.from===id?"Outgoing assertion":"Incoming assertion"),evidence);
 return row;
}
function renderTrail(){
 const prompt=$("trail-prompt"),start=$("trail-start"),stop=$("trail-stop");
 stop.hidden=!trail;start.textContent=trail?.step===2?"Another trail":trail?"New trail":"Start trail";
 if(!trail){prompt.textContent="Follow one real source assertion in two steps.";return;}
 const e=trail.edge,label=String(e.relation).replaceAll("_"," ");
 if(trail.step===0)prompt.textContent="Step 1 of 2 · Select "+e.from+" in the graph or References list.";
 else if(trail.step===1)prompt.textContent="Step 2 of 2 · Follow its “"+label+"” link to "+e.to+". Open “Meaning & provenance” to check the evidence.";
 else prompt.textContent="Trail complete · "+e.from+" → "+label+" → "+e.to+". Source: "+(e.source?.name||e.source_id||e.asserted_by||"catalog")+(e.source?.revision?" · revision "+e.source.revision:"")+". This link alone does not prove product impact.";
}
function startTrail(){
 const shown=new Set(visible().map(n=>n.id));
 const candidates=graph.edges.filter(e=>shown.has(e.from)&&shown.has(e.to)&&e.from!==e.to);
 if(!candidates.length){$("trail-prompt").textContent="No documented link is visible here. Show families or expand a reference, then try again.";return;}
 const preferred=candidates.filter(e=>e.from===selected),pool=preferred.length?preferred:candidates;
 const edge=pool[trailIndex++%pool.length];
 trail={edge,step:selected===edge.from?1:0};renderTrail();
}
$("trail-start").onclick=startTrail;
$("trail-stop").onclick=()=>{trail=null;renderTrail();};
function advanceTrail(id){
 if(!trail)return;
 if(trail.step===0&&id===trail.edge.from)trail.step=1;
 else if(trail.step===1&&id===trail.edge.to)trail.step=2;
 renderTrail();
}
function inspectNative(n,box){
 box.replaceChildren(element("div",n.native_id||n.id,"detail-id"),element("div",n.title||n.id,"detail-title"));
 addField(box,"Kind",n.kind);addField(box,"Status",n.status);
 for(const [k,v] of Object.entries(n.native_details||{})){if(Array.isArray(v)){for(const item of v)addField(box,k,[item.kind,item.source,item.base_score,item.vector].filter(x=>x!=null).join(" · "));}else addField(box,k,v);}
 for(const [key,input] of Object.entries(n.inputs||{})){
  addField(box,key.toUpperCase()+" observation SHA-256",input.sha256);
  addField(box,key.toUpperCase()+" received at",input.received_at);
 }
 if(n.family==="CVE"){
  const note=element("p","Source statuses are stored observations, not live availability or exploitability.","muted");box.append(note);
  const b=element("button","Expand neighborhood");b.onclick=()=>loadGraph(n.id);box.append(b);
 }
 box.append(element("h2","Documented relationships"));
 for(const e of graph.edges.filter(e=>e.from===n.id||e.to===n.id)){
  box.append(relationshipRow(e,n.id));
 }
}
async function inspect(id){
 selected=id;advanceTrail(id);dirty=true;renderItems();const token=++detailRequest,box=$("details");box.replaceChildren(element("p","Loading reference…","muted"));
 const node=graph.nodes.find(n=>n.id===id);
 if(node?.native_details){inspectNative(node,box);return;}
 try{const data=await get("/v1/references/"+encodeURIComponent(id));if(token!==detailRequest)return;const n=data.record;
 box.replaceChildren(element("div",n.identifier,"detail-id"),element("div",n.title||n.identifier,"detail-title"));
 if(n.statement)box.append(element("p",n.statement,"muted"));
 addField(box,"Kind",n.kind);addField(box,"Category",n.category);addField(box,"Platform",n.platform||(n.platforms||[]).join(", "));addField(box,"Lifecycle",n.lifecycle_status);
 addField(box,"Source",n.source?.name);addField(box,"Revision",n.source?.revision);addField(box,"Archive SHA-256",n.source?.archive_sha256);
 if(n.uri){try{const url=new URL(n.uri);if(url.protocol==="https:"){const a=element("a","Official reference ↗");a.href=url.href;a.target="_blank";a.rel="noopener noreferrer";box.append(a)}}catch{}}
 const actions=element("div",null,"detail-actions"),focus=element("button","Expand neighborhood");focus.onclick=()=>loadGraph(id);actions.append(focus);box.append(actions);
 const list=graph.edges.filter(e=>e.from===id||e.to===id);box.append(element("h2","Relationships in view"));
 if(!list.length)box.append(element("p","No documented edges in this view.","muted"));
 for(const e of list)box.append(relationshipRow(e,id));
 }catch(e){if(token===detailRequest)box.replaceChildren(element("p","Reference unavailable: "+e.message,"muted"));}
}
$("search").addEventListener("submit",async e=>{e.preventDefault();const q=$("query").value.trim();if(!q)return;const exact=/^(?:(?:CWE|CAPEC|MASWE)-[0-9]+|(?:MASVS|MASTG)-[A-Z0-9]+(?:-[A-Z0-9]+)*|ATTACK-[A-Z]+[0-9]+(?:-[0-9]+)?|CVE-[0-9]{4}-[0-9]{4,})$/i;
 if(q.length<=96&&exact.test(q))return loadGraph(q.toUpperCase());const token=++searchRequest;++graphRequest;status("Searching local index…");
 try{const data=await get("/v1/search",{q,limit:30,mode:$("mode").value});if(token!==searchRequest)return;searchResults=data.hits.map(h=>({id:h.record.identifier,title:h.record.title,kind:h.record.kind}));renderItems();status(searchResults.length+" "+$("mode").value+" results — select a reference");}catch(e){if(token===searchRequest)status("Search unavailable: "+e.message);}
});
const mini=$("minimap"),miniCtx=mini.getContext("2d");
function resize(){const r=canvas.getBoundingClientRect(),m=mini.getBoundingClientRect(),d=Math.min(2,devicePixelRatio||1);width=r.width;height=r.height;canvas.width=Math.max(1,width*d);canvas.height=Math.max(1,height*d);ctx.setTransform(d,0,0,d,0,0);mini.width=Math.max(1,m.width*d);mini.height=Math.max(1,m.height*d);miniCtx.setTransform(d,0,0,d,0,0);dirty=true;}
new ResizeObserver(resize).observe(canvas);resize();
const stars=Array.from({length:150},(_,i)=>[(hash("x"+i)%1000)/1000,(hash("y"+i)%1000)/1000,0.4+(i%5)*.13]);
function project(n){const p=scenePositions.get(n.id);if(!p)return null;let x=p.x,y=p.y,z=p.z;
 if(!flat){const a=x*Math.cos(yaw)-z*Math.sin(yaw),b=x*Math.sin(yaw)+z*Math.cos(yaw);x=a;const c=y*Math.cos(pitch)-b*Math.sin(pitch);z=y*Math.sin(pitch)+b*Math.cos(pitch);y=c;}else z=0;
 const perspective=650/(650-Math.min(350,z)),s=Math.min(width/470,height/420)*zoom*perspective;
 return {n,x:width/2+x*s+panX,y:height/2+y*s+panY,z,worldX:x,worldY:-y,worldZ:Math.min(350,z),r:(n.kind==="cluster"?Math.min(26,10+Math.sqrt(n.count)*2):Math.min(10,Math.max(2.8,3+Math.sqrt(n.degree||0)*.65)))*perspective};
}
function drawMini(map){
 const mw=mini.clientWidth,mh=mini.clientHeight;if(!mw||!mh)return;
 miniMap=ExplorerGraph.miniTransform(projected,mw,mh,width,height);
 const {x,y,scale}=miniMap;
 miniCtx.clearRect(0,0,mw,mh);miniCtx.strokeStyle="#50608066";miniCtx.lineWidth=.7;
 for(const e of scene.edges){const a=map.get(e.from),b=map.get(e.to);if(!a||!b)continue;miniCtx.beginPath();miniCtx.moveTo(x+a.x*scale,y+a.y*scale);miniCtx.lineTo(x+b.x*scale,y+b.y*scale);miniCtx.stroke();}
 for(const p of projected){miniCtx.fillStyle=color(p.n);miniCtx.beginPath();miniCtx.arc(x+p.x*scale,y+p.y*scale,1.8,0,Math.PI*2);miniCtx.fill();}
 miniCtx.strokeStyle="#67e8f9";miniCtx.lineWidth=1;miniCtx.strokeRect(x,y,width*scale,height*scale);
}
function draw(time){
 const dt=Math.min(35,time-lastTime||16);lastTime=time;
 if(document.hidden||(!spinning&&!dirty)){requestAnimationFrame(draw);return;}
 if(spinning&&!flat&&!drag)yaw+=dt*.00016;
 dirty=false;
 ctx.clearRect(0,0,width,height);if(!width||!height){requestAnimationFrame(draw);return;}
 if(!gpu){const grad=ctx.createRadialGradient(width*.5,height*.5,10,width*.5,height*.5,Math.max(width,height)*.75);grad.addColorStop(0,"#13243b");grad.addColorStop(1,"#050914");ctx.fillStyle=grad;ctx.fillRect(0,0,width,height);}
 for(const [x,y,r] of stars){ctx.fillStyle="#56729250";ctx.beginPath();ctx.arc(x*width,y*height,r,0,Math.PI*2);ctx.fill();}
 projected=scene.nodes.map(project).filter(Boolean);const map=new Map(projected.map(p=>[p.n.id,p]));const adjacent=new Set([selected]);
 scene.edges.forEach((e,i)=>{const a=map.get(e.from),b=map.get(e.to);if(!a||!b)return;const active=e.from===selected||e.to===selected;if(active){adjacent.add(e.from);adjacent.add(e.to);}
 if(gpu)return;
 const ac=color(a.n),bc=color(b.n);ctx.beginPath();ctx.moveTo(a.x,a.y);ctx.lineTo(b.x,b.y);ctx.lineWidth=clustered?Math.min(6,1+Math.log2(e.count||1)):active?1.5:.65;const g=ctx.createLinearGradient(a.x,a.y,b.x,b.y);g.addColorStop(0,ac+(active?"cc":"44"));g.addColorStop(1,bc+(active?"cc":"44"));ctx.strokeStyle=g;ctx.stroke();
 if(spinning&&!reduced.matches){const f=(time*.00027+i*.137)%1;ctx.fillStyle=bc;ctx.beginPath();ctx.arc(a.x+(b.x-a.x)*f,a.y+(b.y-a.y)*f,active?2.5:1.25,0,Math.PI*2);ctx.fill();}
 });
 for(const p of [...projected].sort((a,b)=>a.z-b.z)){const c=color(p.n),active=p.n.id===selected;if(!gpu){ctx.beginPath();ctx.arc(p.x,p.y,p.r*(active?1.3:1),0,Math.PI*2);ctx.shadowColor=c;ctx.shadowBlur=active?19:8;ctx.fillStyle=c;ctx.fill();ctx.shadowBlur=0;}
 if(active){ctx.strokeStyle="#fff";ctx.lineWidth=1;ctx.beginPath();ctx.arc(p.x,p.y,p.r+6,0,Math.PI*2);ctx.stroke();}
 }
 // Prioritize selected and related labels, then suppress overlapping labels.
 const candidates=[...projected].sort((a,b)=>((b.n.id===selected?100000:0)+(adjacent.has(b.n.id)?1000:0)+(b.n.degree||0))-((a.n.id===selected?100000:0)+(adjacent.has(a.n.id)?1000:0)+(a.n.degree||0)));
 const labelBoxes=[];
 for(const p of candidates){
  const active=p.n.id===selected;
  if(!(clustered||active||adjacent.has(p.n.id)||projected.length<=35||p.n.degree>=12||zoom>1.5))continue;
  const label=clustered?p.n.id+" · "+p.n.count:p.n.id;
  ctx.font=active?"600 12px monospace":"10px monospace";ctx.textAlign="center";ctx.textBaseline="bottom";
  const tw=ctx.measureText(label)?.width||label.length*6, y=p.y-p.r-5;
  const rect={left:p.x-tw/2-3,right:p.x+tw/2+3,top:y-15,bottom:y+2};
  if(!active&&labelBoxes.some(b=>rect.left<b.right&&rect.right>b.left&&rect.top<b.bottom&&rect.bottom>b.top))continue;
  labelBoxes.push(rect);ctx.strokeStyle="#050914";ctx.lineWidth=3;ctx.strokeText(label,p.x,y);ctx.fillStyle=active?"#fff":"#b5c5da";ctx.fillText(label,p.x,y);
 }
 if(gpu){try{gpu.draw({projected,edges:scene.edges,width,height,zoom,panX,panY,selected,time,animated:spinning&&!reduced.matches,color});}catch(e){recoverRenderer(gpu?.backend,"Graphics renderer failed.");}}
 drawMini(map);
 requestAnimationFrame(draw);
}
requestAnimationFrame(draw);
canvas.addEventListener("pointerdown",e=>{drag={x:e.clientX,y:e.clientY,moved:0,pan:e.shiftKey||flat};canvas.setPointerCapture(e.pointerId);});
canvas.addEventListener("pointermove",e=>{if(!drag)return;dirty=true;const dx=e.clientX-drag.x,dy=e.clientY-drag.y;drag.moved+=Math.abs(dx)+Math.abs(dy);drag.x=e.clientX;drag.y=e.clientY;if(drag.pan){panX+=dx;panY+=dy;}else{yaw+=dx*.008;pitch=Math.max(-1.4,Math.min(1.4,pitch+dy*.008));}});
canvas.addEventListener("pointerup",e=>{if(drag&&drag.moved<8){const r=canvas.getBoundingClientRect(),x=e.clientX-r.left,y=e.clientY-r.top;let best=null,dist=Infinity;for(const p of projected){const d=Math.hypot(p.x-x,p.y-y);if(d<dist&&d<Math.max(14,p.r+5)){best=p;dist=d;}}if(best){if(clustered){clustered=false;clusterButton();if(graph.schema_version==="knowledge-explorer-advisory/v1"){refreshScene();}else loadGraph(null,best.n.id);}else inspect(best.n.id);}}drag=null;});
canvas.addEventListener("pointercancel",()=>{drag=null;});
canvas.addEventListener("wheel",e=>{e.preventDefault();dirty=true;zoom=Math.max(.35,Math.min(4,zoom*Math.exp(-e.deltaY*.001)));},{passive:false});
$("overview").onclick=()=>loadGraph();$("reset").onclick=reset;
function clusterButton(){$("clusters").setAttribute("aria-pressed",String(clustered));$("clusters").textContent=clustered?"Reference view":"Cluster view";}
$("clusters").onclick=()=>{clustered=!clustered;clusterButton();reset();refreshScene();renderCounts();};
$("depth").onchange=()=>{if(graph.center)loadGraph(graph.center);};
$("node-limit").onchange=()=>loadGraph(graph.center||null,graph.family||null);
function fitCamera(){zoom=1;panX=0;panY=0;let points=scene.nodes.map(project).filter(Boolean);const f=ExplorerGraph.fit(points,width,height,Math.min(130,width/5,height/5));zoom=Math.min(3,f.scale);panX=(width/2-f.x)*zoom;panY=(height/2-f.y)*zoom;dirty=true;}
$("fit").onclick=fitCamera;
mini.addEventListener("click",e=>{if(!miniMap)return;const r=mini.getBoundingClientRect();const x=(e.clientX-r.left-miniMap.x)/miniMap.scale,y=(e.clientY-r.top-miniMap.y)/miniMap.scale;panX+=width/2-x;panY+=height/2-y;dirty=true;});
document.addEventListener("visibilitychange",()=>{dirty=true;});
$("dimension").onclick=()=>{flat=!flat;$("dimension").textContent=flat?"3D view":"2D view";reset();};
function spinLabel(){$("rotate").textContent=spinning?"Pause rotation":"Resume rotation";}
$("rotate").onclick=()=>{spinning=!spinning;dirty=true;spinLabel();};spinLabel();
reduced.addEventListener("change",e=>{if(e.matches){spinning=false;dirty=true;spinLabel();}});
$("fullscreen").onclick=()=>{if(document.fullscreenElement)document.exitFullscreen();else document.querySelector(".stage").requestFullscreen().catch(()=>status("Fullscreen unavailable"));};
$("export").onclick=()=>{const nodes=visible(),ids=new Set(nodes.map(n=>n.id));const data={...graph,nodes,edges:graph.edges.filter(e=>ids.has(e.from)&&ids.has(e.to)),truncated:graph.truncated||nodes.length!==graph.nodes.length};const url=URL.createObjectURL(new Blob([JSON.stringify(data,null,2)],{type:"application/json"}));const a=element("a");a.href=url;a.download="knowledge-subgraph.json";a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);};
function replaceGpuCanvas(){
 const old=$("gpu"),fresh=document.createElement("canvas");fresh.id="gpu";fresh.setAttribute("aria-hidden","true");old.replaceWith(fresh);return fresh;
}
function fallback(message){
 ++gpuRequest;if(gpu){try{gpu.dispose();}catch{}gpu=null;}
 $("gpu").style.visibility="hidden";$("renderer-label").textContent="Canvas";$("renderer").value="canvas";dirty=true;if(message)status(message);
}
function recoverRenderer(backend,message){
 if(backend==="WebGPU"){status(message+" Trying WebGL 2.");$("renderer").value="webgl";selectRenderer("webgl");}
 else fallback(message+" Switched to Canvas.");
}
async function selectRenderer(mode){
 if(mode==="canvas"){fallback();return;}
 if(!gpuAvailable){fallback("GPU renderer is not built; Canvas remains available.");return;}
 const token=++gpuRequest;if(gpu){try{gpu.dispose();}catch{}gpu=null;}
 const target=replaceGpuCanvas();$("renderer-label").textContent="Initializing GPU…";dirty=true;
 try{
  const module=await import("/explorer_gpu.js");
  if(token!==gpuRequest)return;
  const next=await module.createRenderer(target,backend=>{if(token===gpuRequest)recoverRenderer(backend,"Graphics context lost.");},{forceWebGL:mode==="webgl"});
  if(token!==gpuRequest){next.dispose();return;}
  gpu=next;target.style.visibility="visible";$("renderer-label").textContent=next.backend;dirty=true;
 }catch(e){if(token===gpuRequest){if(mode==="auto"){status("WebGPU unavailable. Trying WebGL 2.");$("renderer").value="webgl";selectRenderer("webgl");}else fallback("GPU unavailable; switched to Canvas.");}}
}
$("renderer").onchange=()=>selectRenderer($("renderer").value);
get("/v1/explorer/capabilities").then(data=>{
 advisoryAvailable=!!data.advisory_context;gpuAvailable=!!data.gpu_renderer;if(gpuAvailable&&$("renderer").value==="auto")selectRenderer("auto");
 for(const mode of data.search_modes){if(mode==="lexical")continue;const opt=element("option",mode);opt.value=mode;$("mode").append(opt);}
}).catch(()=>{});
loadGraph();
let generationId=null,generationPolling=false,generationSupported=true;
async function pollGeneration(){
 if(generationPolling||!generationSupported)return;
 generationPolling=true;
 try{
  const info=await get("/v1/knowledge/status");
  if(!info.generation)return;
  const label=$("knowledge-state");
  label.textContent=info.adoption_error?"Prior knowledge · Update failed":info.last_run_status==="partial"?"Knowledge partial · Read-only":"Knowledge current · Read-only";
  label.title="Generation "+info.generation;
  if(generationId&&generationId!==info.generation){
   const center=graph.center||null,familyFilter=graph.family||null,previousSelection=selected;
   const previousHidden=new Set(hidden),previousClusters=clustered;
   if(await loadGraph(center,familyFilter)){
    hidden=previousHidden;clustered=previousClusters;clusterButton();refreshScene();renderSources();renderItems();renderCounts();
    if(previousSelection&&graph.nodes.some(n=>n.id===previousSelection))await inspect(previousSelection);
    status("Knowledge updated from a verified generation.");
    generationId=info.generation;
   }
  }else generationId=info.generation;
 }catch(e){
  if(e.message==="not_found")generationSupported=false;
  else $("knowledge-state").textContent="Knowledge status unavailable";
 }finally{generationPolling=false;}
}
pollGeneration();
setInterval(()=>{if(!document.hidden)pollGeneration();},15000);
document.addEventListener("visibilitychange",()=>{if(!document.hidden)pollGeneration();});
