// SPDX-License-Identifier: GPL-2.0-or-later
// Explicit portable Wasm backend. Local files/CPU on this host; never a
// fallback for the native PE backend, never a websocket or remote Linux.
import fs from 'node:fs';
import {createHash,randomUUID} from 'node:crypto';
import {resolve,join,dirname,relative,sep,isAbsolute} from 'node:path';
import {pathToFileURL} from 'node:url';
import {GuestChannel} from '../browser/control.mjs';
import {GuestHttpEndpoint} from '../browser/guest-http.mjs';
import {uploadFile,downloadFile} from '../browser/files.mjs';
import {wasmHandshake,WASM_PORTABLE_CAPABILITIES} from '../browser/chrix.mjs';

const check=(ok,msg)=>{if(!ok)throw new Error(msg);},hash=b=>createHash('sha256').update(b).digest('hex'),uid=()=>randomUUID().replaceAll('-','');
const safeName=s=>typeof s==='string'&&/^[a-z][a-z0-9-]{0,39}$/.test(s)&&!/^(con|prn|aux|nul|com[1-9]|lpt[1-9])$/.test(s);
const inside=(p,base)=>{const rel=relative(base,p);return rel===''||(!isAbsolute(rel)&&rel!=='..'&&!rel.startsWith('..'+sep));};
function loadLocal(p,limit){const st=fs.lstatSync(p);check(st.isFile()&&!st.isSymbolicLink()&&st.size<=limit,'not a bounded regular file');return fs.readFileSync(p);}
function localDir(p){fs.mkdirSync(p,{recursive:true,mode:0o700});const st=fs.lstatSync(p);check(st.isDirectory()&&!st.isSymbolicLink(),'linked machine directory refused');}
function writeNew(path,bytes){const fd=fs.openSync(path,'wx',0o600);try{fs.writeFileSync(fd,bytes);fs.fsyncSync(fd);}finally{fs.closeSync(fd);}}
function replace(path,bytes){const t=join(dirname(path),'.write-'+uid());writeNew(t,bytes);try{fs.renameSync(t,path);}finally{if(fs.existsSync(t))fs.unlinkSync(t);}}
function fileHash(path){const h=createHash('sha256'),buf=Buffer.alloc(1<<18),fd=fs.openSync(path,'r');try{for(;;){const n=fs.readSync(fd,buf);if(!n)break;h.update(buf.subarray(0,n));}}finally{fs.closeSync(fd);}return h.digest('hex');}
async function runtime(dir,pin){
  const base=fs.realpathSync(dir);const data=loadLocal(join(base,'local-inventory.json'),65536);check(/^[a-f0-9]{64}$/i.test(pin)&&hash(data)===pin.toLowerCase(),'runtime inventory mismatch');const inventory=JSON.parse(data);
  for(const [n,expected] of Object.entries(inventory)){const p=fs.realpathSync(join(base,n));check(inside(p,base)&&fs.statSync(p).isFile()&&fileHash(p)===expected,'runtime asset mismatch: '+n);}
  const vendor=join(base,'vendor');const visit=(dir)=>{for(const e of fs.readdirSync(dir,{withFileTypes:true})){const p=join(dir,e.name);if(e.isDirectory())visit(p);else check(!e.isSymbolicLink()&&Object.hasOwn(inventory,relative(base,p).split(sep).join('/')),'unexpected runtime module');}};visit(vendor);
  for(const n of ['vendor/node.mjs','manifest.json','chrix-web.wasm','init.cpio','alpine.erofs','blank.ext4'])check(Object.hasOwn(inventory,n),'missing runtime asset '+n);
  const info=JSON.parse(loadLocal(join(base,'manifest.json'),8192));const get=m=>{check(m&&/^[a-z0-9.-]+$/.test(m.name)&&inventory[m.name]===m.sha256,'invalid asset reference');const b=loadLocal(join(base,m.name),200*1024**2);check(b.length===m.size&&hash(b)===m.sha256,'bad asset');return b;};
  return {info,get,host:await import(pathToFileURL(join(vendor,'node.mjs')).href),base};
}
class ReadOnly{
  constructor(buf,h){this.buf=buf;this.size=buf.length;this.pin=h;this.flags=1;this.readOnly=true;}
  read(off,views){for(const a of views){range(off,a.length,this.size);a.set(this.buf.subarray(off,off+a.length));off+=a.length;}}
  write(){throw new Error('read-only distro');}snapshotState(){return {name:'distribution',identity:this.pin,gen:0};}snapshotSeal(){return {state:this.snapshotState(),done:Promise.resolve()};}
}
function range(o,n,max){check(Number.isSafeInteger(o)&&Number.isSafeInteger(n)&&o>=0&&n>=0&&o<=max-n,'disk I/O exceeds size');}
class Disk{
  constructor(dir,blank,base){this.dir=dir;this.flags=2;this.persistent=true;this.waiters=[];this.flushSeq=0;this.size=blank.length;this.dirty=false;const meta=this.meta=join(dir,'disk.json');
    if(!fs.existsSync(meta)){const r={version:1,id:uid(),gen:0,base};writeNew(join(dir,r.id+'.ext4'),blank);writeNew(meta,Buffer.from(JSON.stringify(r)));}
    const r=this.r=JSON.parse(loadLocal(meta,2048));check(r.version===1&&/^[0-9a-f]{32}$/.test(r.id)&&r.base===base&&Number.isSafeInteger(r.gen)&&r.gen>=0,'wrong persistent disk');const path=join(dir,r.id+'.ext4');check(fs.lstatSync(path).isFile(),'not a private disk');this.fd=fs.openSync(path,'r+');try{check(fs.fstatSync(this.fd).size===this.size,'wrong disk length');}catch(e){fs.closeSync(this.fd);throw e;}}
  read(off,views){for(const b of views){range(off,b.length,this.size);let n=0;while(n<b.length){const v=fs.readSync(this.fd,b,n,b.length-n,off+n);check(v,'short disk read');n+=v;}off+=n;}}
  write(off,views){for(const b of views){range(off,b.length,this.size);if(!b.length)continue;if(!this.dirty){check(this.r.gen<Number.MAX_SAFE_INTEGER,'disk generation exhausted');this.r.gen++;replace(this.meta,Buffer.from(JSON.stringify(this.r)));this.dirty=true;}let n=0;while(n<b.length){const v=fs.writeSync(this.fd,b,n,b.length-n,off+n);check(v,'short disk write');n+=v;}off+=n;}}
  flush(){fs.fsyncSync(this.fd);this.flushSeq++;for(const p of this.waiters.splice(0))p();}
  whenFlushed(after){return this.flushSeq>after?Promise.resolve():new Promise(r=>this.waiters.push(r));}
  snapshotState(){return {name:'data',identity:this.r.id,gen:this.r.gen,stamp:this.r.base};}
  snapshotSeal(){this.flush();this.dirty=false;return {state:this.snapshotState(),done:Promise.resolve()};}
  close(){if(this.fd!==null){try{this.flush();}finally{fs.closeSync(this.fd);this.fd=null;}}}
}
export class PortableMachine{
  get capabilities(){return WASM_PORTABLE_CAPABILITIES;}
  supports(name){return WASM_PORTABLE_CAPABILITIES.includes(name);}
  async initialize(params={}){return wasmHandshake('portable',params);}
  static async boot({assets,inventorySha256,home,name,cpus=1,distro='alpine',restore=false,onOutput=()=>{}}){
    check(safeName(name)&&[1,2,4].includes(cpus),'invalid machine name or CPU count');check(typeof WebAssembly.Suspending==='function','local Node with JSPI required');const rt=await runtime(assets,inventorySha256);home=resolve(home);check(!inside(home,rt.base),'machine data must be outside runtime');localDir(home);const dir=join(home,name);localDir(dir);
    const lease=join(dir,'lease.json'),leaseId=uid();writeNew(lease,Buffer.from(JSON.stringify({pid:process.pid,id:leaseId})));let disk,vm,channel,ok=false;
    function release(){try{channel?.close();disk?.close();}finally{const r=JSON.parse(loadLocal(lease,256));check(r.id===leaseId,'machine lease changed');fs.unlinkSync(lease);}}
    try{const {info,get,host}=rt,k=cpus===1?info.kernel:info.smp;check(['alpine','debian'].includes(distro),'unknown distribution');const rootInfo=distro==='alpine'?info.root:info.debian;check(rootInfo,'distribution missing from local assets');const kernel=await WebAssembly.compile(get(k));check(WebAssembly.Module.exports(kernel).some(x=>x.name==='chrix_web_abi'),'wrong engine');const identity=[k.sha256,info.initrd.sha256,rootInfo.sha256,cpus].join(':');disk=new Disk(dir,get(info.blank),info.blank.sha256+':'+rootInfo.sha256);let saved;
      if(restore){const m=JSON.parse(loadLocal(join(dir,'checkpoint.json'),4096));check(m.version===1&&m.identity===identity&&/^snapshot-[a-f0-9]{32}$/.test(m.file)&&m.disk?.id===disk.r.id&&m.disk.gen===disk.r.gen,'snapshot build, CPU count or disk generation mismatch');const bytes=loadLocal(join(dir,m.file),200*1024**2);check(bytes.length===m.size&&hash(bytes)===m.sha256,'snapshot bytes mismatch');saved=host.decodeSnapshot(bytes);}
      vm=await host.createKernel({kernel,restore:saved,initrd:get(info.initrd),cmdline:'console=hvc0 rdinit=/chrix-web-init',aslr:true,memoryMiB:cpus>1?256:128,memoryFallbackMiB:[],cpus,jit:false,vsock:true,disks:[new ReadOnly(get(rootInfo),rootInfo.sha256),disk],onOutput,log:()=>{}});
      check(vm.kernel.exports.chrix_web_abi()===0x43574201&&vm.kernel.cpus===cpus&&(cpus===1||vm.kernel.exports.chrix_web_smp?.()===1),'unverified CPU backend');channel=new GuestChannel(vm.vsock);const m=new PortableMachine(vm,channel,dir,host,identity,disk);m.exited=vm.exited.then(r=>{m.closed=true;release();return r;});ok=true;return m;
    }finally{if(!ok){if(vm)await vm.stop({code:1,reason:'startup refused'}).catch(()=>{});release();}}
  }
  constructor(vm,channel,dir,host,identity,disk){this.vm=vm;this.channel=channel;this.dir=dir;this.host=host;this.identity=identity;this.disk=disk;this.seq=0;this.closed=false;this.saving=false;}
  proof(){return {backend:'chrix-wasm-node',cpus:this.vm.kernel.cpus,retired:String(this.vm.kernel.exports.chrix_web_retired())};}
  openHttp(port){return new GuestHttpEndpoint(port,(...a)=>this.run(...a));}
  #part(type,path,bytes){check(!this.closed&&!this.saving,'machine not running');return this.channel.transfer({type,path,bytes,id:++this.seq});}
  uploadFile(path,data,opts){return uploadFile(this.#part.bind(this),path,data,opts);}
  downloadFile(path,opts){return downloadFile(this.#part.bind(this),path,opts);}
  write(data){check(!this.closed&&!this.saving,'machine not running');this.vm.write(data);}
  async run(path,args=[],{cwd='/',stdin=new Uint8Array(),timeout=120,signal}={}){check(!this.closed&&!this.saving,'machine not running');if(signal?.aborted)throw new Error('cancelled');const id=++this.seq,cancel=()=>this.channel.cancel(id);signal?.addEventListener('abort',cancel,{once:true});try{return await this.channel.run({id,path,args,cwd,stdin,seconds:timeout});}finally{signal?.removeEventListener('abort',cancel);}}
  createFile(path,bytes){check(!this.closed&&!this.saving,'machine not running');return this.channel.create({id:++this.seq,path,bytes});}
  readFile(path){check(!this.closed&&!this.saving,'machine not running');return this.channel.read({id:++this.seq,path});}
  async snapshot(){check(!this.closed&&!this.saving&&!this.channel.active,'guest operations pending');this.saving=true;let committed=false;
    try{await this.vm.snapshot({commitTimeoutMs:30000,commit:(snap,signal)=>{const bytes=this.host.encodeSnapshot(snap),file='snapshot-'+uid(),target=join(this.dir,file);check(bytes.length<=200*1024**2,'snapshot limit');let old;const ptr=join(this.dir,'checkpoint.json');if(fs.existsSync(ptr))old=JSON.parse(loadLocal(ptr,4096));writeNew(target,bytes);
        try{signal.throwIfAborted();replace(ptr,Buffer.from(JSON.stringify({version:1,file,sha256:hash(bytes),size:bytes.length,identity:this.identity,disk:{id:this.disk.r.id,gen:this.disk.r.gen}})));committed=true;}finally{if(!committed)fs.unlinkSync(target);}if(old&&/^snapshot-[a-f0-9]{32}$/.test(old.file)&&old.file!==file){try{fs.unlinkSync(join(this.dir,old.file));}catch{}}}});check(committed,'checkpoint not committed');await this.exited;}finally{this.saving=false;}}
  async shutdown(){if(!this.closed)this.write('if [ -x /usr/local/lib/chrix/busybox ]; then /usr/local/lib/chrix/busybox poweroff -f; else poweroff -f; fi\n');return this.exited;}
  async abort(){if(!this.closed)await this.vm.stop({code:1,reason:'explicit abort'});return this.exited;}
}
