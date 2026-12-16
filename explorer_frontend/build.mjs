import {build} from "esbuild";
import {fileURLToPath} from "node:url";
import {copyFile} from "node:fs/promises";
const root=new URL("../security_knowledge_core/explorer_assets/",import.meta.url);
await build({entryPoints:[fileURLToPath(new URL("./renderer.js",import.meta.url))],outfile:fileURLToPath(new URL("explorer_gpu.js",root)),bundle:true,format:"esm",minify:true,target:"es2022",legalComments:"inline"});
await copyFile(new URL("./node_modules/three/LICENSE",import.meta.url),new URL("explorer_gpu.LICENSE.txt",root));
