// Optional offline Three.js modern renderer; loaded only when locally built.
import {
  WebGPURenderer, Scene, PerspectiveCamera, BufferGeometry, BufferAttribute,
  LineBasicMaterial, LineSegments, InstancedMesh, PlaneGeometry, MeshBasicMaterial,
  DataTexture, RGBAFormat, SRGBColorSpace, AdditiveBlending, Object3D, Color,
  LinearFilter, DynamicDrawUsage
} from "three/webgpu";

const MAX_NODES=120, MAX_EDGES=300;
function glowTexture(){
 const size=64,data=new Uint8Array(size*size*4);
 for(let y=0;y<size;y++)for(let x=0;x<size;x++){
  const d=Math.hypot((x+.5)/size*2-1,(y+.5)/size*2-1);
  const core=Math.exp(-d*d*26),halo=.32*Math.exp(-d*d*5.5);
  const a=Math.min(1,(core+halo)*Math.max(0,Math.min(1,(1-d)*8)));
  const p=(y*size+x)*4;data[p]=data[p+1]=data[p+2]=255;data[p+3]=Math.round(a*255);
 }
 const texture=new DataTexture(data,size,size,RGBAFormat);
 texture.colorSpace=SRGBColorSpace;texture.minFilter=LinearFilter;texture.magFilter=LinearFilter;texture.needsUpdate=true;
 return texture;
}
export async function createRenderer(canvas, onLost=()=>{}, {forceWebGL=false}={}){
 // Prefer a real WebGPU adapter, not an emulated device that may lose context.
 if(!forceWebGL){
  try{
   const adapter=await globalThis.navigator?.gpu?.requestAdapter({powerPreference:"high-performance"});
   const info=adapter?.info;
   if(!adapter||info?.isFallbackAdapter||/swiftshader|llvmpipe|software/i.test([info?.vendor,info?.architecture,info?.description].join(" ")))forceWebGL=true;
  }catch{forceWebGL=true;}
 }
 const renderer=new WebGPURenderer({canvas,antialias:true,alpha:true,forceWebGL});
 try{await renderer.init();}catch(error){renderer.dispose();throw error;}
 const backend=renderer.backend?.isWebGPUBackend?"WebGPU":"WebGL 2";
 const scene=new Scene(),camera=new PerspectiveCamera(45,1,.1,2000);
 camera.position.z=650;renderer.setClearColor(0x000000,0);
 const xyz=new Float32Array(MAX_EDGES*6),rgb=new Float32Array(MAX_EDGES*6);
 const geometry=new BufferGeometry();
 geometry.setAttribute("position",new BufferAttribute(xyz,3).setUsage(DynamicDrawUsage));
 geometry.setAttribute("color",new BufferAttribute(rgb,3).setUsage(DynamicDrawUsage));
 const lineMaterial=new LineBasicMaterial({vertexColors:true,transparent:true,opacity:.78,depthWrite:false,blending:AdditiveBlending});
 const lines=new LineSegments(geometry,lineMaterial);lines.frustumCulled=false;lines.renderOrder=1;scene.add(lines);
 const particleTexture=glowTexture(),plane=new PlaneGeometry(1,1);
 const material=new MeshBasicMaterial({map:particleTexture,transparent:true,depthWrite:false,blending:AdditiveBlending,toneMapped:false});
 const nodes=new InstancedMesh(plane,material,MAX_NODES),particles=new InstancedMesh(plane,material,MAX_EDGES);
 for(const mesh of [nodes,particles]){mesh.frustumCulled=false;mesh.count=0;mesh.instanceMatrix.setUsage(DynamicDrawUsage);scene.add(mesh);}
 nodes.renderOrder=2;particles.renderOrder=3;
 const temp=new Object3D(),col=new Color();
 let disposed=false,lost=false,w=0,h=0,lastDpr=0;
 const fail=()=>{if(!disposed&&!lost){lost=true;onLost(backend);}};
 canvas.addEventListener("webglcontextlost",fail);
 renderer.onDeviceLost=fail;renderer.onError=fail;
 function set(mesh,index,x,y,z,diameter,color,brightness=1){
  temp.position.set(x,y,z);temp.scale.set(diameter,diameter,1);temp.updateMatrix();
  mesh.setMatrixAt(index,temp.matrix);mesh.setColorAt(index,col.set(color).multiplyScalar(brightness));
 }
 function draw({projected,edges,width,height,zoom,panX,panY,selected,time,animated,color}){
  if(disposed||lost||width<=0||height<=0)return;
  const dpr=Math.min(2,globalThis.devicePixelRatio||1);
  if(width!==w||height!==h||dpr!==lastDpr){w=width;h=height;lastDpr=dpr;renderer.setPixelRatio(dpr);renderer.setSize(width,height,false);}
  const s=Math.min(width/470,height/420)*zoom;
  camera.aspect=width/height;camera.fov=2*Math.atan(height/(2*650*s))*180/Math.PI;
  camera.updateProjectionMatrix();
  camera.projectionMatrix.elements[8]=-2*panX/width;
  camera.projectionMatrix.elements[9]=2*panY/height;
  camera.projectionMatrixInverse.copy(camera.projectionMatrix).invert();
  const map=new Map(projected.map(p=>[p.n.id,p]));
  let li=0,pi=0,ni=0;
  for(const e of edges){
   const a=map.get(e.from),b=map.get(e.to);if(!a||!b||li>=MAX_EDGES)continue;
   const active=e.from===selected||e.to===selected,brightness=active?.72:.25;
   for(const [i,p] of [[li*6,a],[li*6+3,b]]){
    xyz[i]=p.worldX;xyz[i+1]=p.worldY;xyz[i+2]=p.worldZ;
    col.set(color(p.n)).multiplyScalar(brightness);
    rgb[i]=col.r;rgb[i+1]=col.g;rgb[i+2]=col.b;
   }
   if(animated&&pi<MAX_EDGES){
    const t=(time*.00027+li*.137)%1;
    const x=a.worldX+(b.worldX-a.worldX)*t,y=a.worldY+(b.worldY-a.worldY)*t,z=a.worldZ+(b.worldZ-a.worldZ)*t;
    const diameter=(active?22:13)/(s*(650/(650-z)));
    set(particles,pi++,x,y,z,diameter,color(b.n),active?1.5:1);
   }
   li++;
  }
  for(const p of projected){
   if(ni>=MAX_NODES)break;
   const active=p.n.id===selected;
   const diameter=p.r*(active?6.8:5.2)/(s*(650/(650-p.worldZ)));
   set(nodes,ni++,p.worldX,p.worldY,p.worldZ,diameter,color(p.n),active?1.6:1.1);
  }
  geometry.attributes.position.needsUpdate=true;geometry.attributes.color.needsUpdate=true;geometry.setDrawRange(0,li*2);
  for(const [mesh,count] of [[nodes,ni],[particles,pi]]){mesh.count=count;mesh.instanceMatrix.needsUpdate=true;if(mesh.instanceColor)mesh.instanceColor.needsUpdate=true;}
  renderer.render(scene,camera);
 }
 return {backend,draw,dispose(){if(disposed)return;disposed=true;canvas.removeEventListener("webglcontextlost",fail);geometry.dispose();lineMaterial.dispose();plane.dispose();material.dispose();particleTexture.dispose();nodes.dispose();particles.dispose();if(!lost)renderer.dispose();}};
}
