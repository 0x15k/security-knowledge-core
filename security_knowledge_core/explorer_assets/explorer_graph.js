/* Pure view transformations. Clusters are presentation summaries, not references. */
"use strict";
const ExplorerGraph = (() => {
 const family = n => n.family||n.id.split("-")[0];
 function collapse(nodes, edges) {
  const groups = new Map(), membership = new Map(), links = new Map();
  for (const n of nodes) {
   const key = family(n);
   if (!groups.has(key)) groups.set(key, {id:key, kind:"cluster", title:key, count:0, degree:0, internal:0});
   groups.get(key).count++; membership.set(n.id,key);
  }
  for (const e of edges) {
   const a=membership.get(e.from),b=membership.get(e.to);
   if (!a||!b) continue;
   if(a===b){groups.get(a).internal++;continue;}
   const key=JSON.stringify([a,b]);
   if(!links.has(key))links.set(key,{from:a,to:b,count:0});
   links.get(key).count++;
   groups.get(a).degree++;groups.get(b).degree++;
  }
  return {nodes:[...groups.values()].sort((a,b)=>a.id.localeCompare(b.id)),edges:[...links.values()]};
 }
 function miniTransform(points,width,height,mainWidth,mainHeight) {
  const pad=8;
  const minX=Math.min(0,...points.map(p=>p.x)),maxX=Math.max(mainWidth,...points.map(p=>p.x));
  const minY=Math.min(0,...points.map(p=>p.y)),maxY=Math.max(mainHeight,...points.map(p=>p.y));
  const scale=Math.max(.0001,Math.min((width-2*pad)/Math.max(1,maxX-minX),(height-2*pad)/Math.max(1,maxY-minY)));
  const x=pad+(width-2*pad-(maxX-minX)*scale)/2-minX*scale;
  const y=pad+(height-2*pad-(maxY-minY)*scale)/2-minY*scale;
  return {x,y,scale};
 }
 function fit(points,width,height,padding=48){
  if(!points.length)return {scale:1,x:0,y:0};
  const minX=Math.min(...points.map(p=>p.x)),maxX=Math.max(...points.map(p=>p.x));
  const minY=Math.min(...points.map(p=>p.y)),maxY=Math.max(...points.map(p=>p.y));
  const scale=Math.max(.1,Math.min(4,(width-2*padding)/Math.max(1,maxX-minX),(height-2*padding)/Math.max(1,maxY-minY)));
  return {scale,x:(minX+maxX)/2,y:(minY+maxY)/2};
 }
 return {collapse,miniTransform,fit};
})();
if(typeof module!=="undefined"&&module.exports)module.exports=ExplorerGraph;
