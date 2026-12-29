'use strict';
const fs=require('node:fs'),path=require('node:path'),http=require('node:http'),ts=require('typescript'),assert=require('node:assert/strict');
const root=process.argv[2];
require.extensions['.ts']=function(mod,filename){
 const out=ts.transpileModule(fs.readFileSync(filename,'utf8'),{compilerOptions:{module:ts.ModuleKind.CommonJS,target:ts.ScriptTarget.ES2022,esModuleInterop:true},reportDiagnostics:true});
 if(out.diagnostics?.length)throw Error('transpile failed');mod._compile(out.outputText,filename);
};
const {MaintenanceTransport,validateMaintenanceRequest,MaintenanceInputError,isMaintenanceAdmin,MAINTENANCE_SOCKET}=require(path.join(root,'src/modules/maintenance/maintenance.transport.ts'));
const tunnel=require(path.join(root,'src/modules/maintenance/tunnels.contract.ts'));
const prefix='tunnels.cascade.';
const fakeId=n=>'00000000-0000-0000-0000-'+n.toString(16).padStart(12,'0');
const spec={entryUuid:fakeId(1),exitUuid:fakeId(2),sourceHostUuid:fakeId(7),clientPort:9443,bridgePort:18001,tunnelPort:20022,sshPort:21001,mode:'reverse',remark:'Fixture reverse transport',squadUuids:[fakeId(8),fakeId(9)]};
const transport=new MaintenanceTransport();
const call=(action,payload={},confirm=false)=>transport.execute({action,payload,confirm});
async function raw(action,payload={},confirm=false){
 return new Promise((resolve,reject)=>{
  const body=JSON.stringify({action,payload,confirm});
  const req=http.request({socketPath:MAINTENANCE_SOCKET,path:'/execute',method:'POST',headers:{'Content-Type':'application/json','Content-Length':Buffer.byteLength(body)}},res=>{
   let text='';res.on('data',v=>text+=v);res.on('end',()=>resolve(JSON.parse(text)));
  });req.on('error',reject);req.end(body);
 });
}
async function job(action,payload={},confirm=false){
 let r=await call(action,payload,confirm);assert.equal(r.ok,true);
 const id=r.result.jobId;
 for(let n=0;n<300;n++){
  const st=await call('job.status',{id});assert.equal(st.ok,true);
  if(st.result.state==='succeeded')return st.result.result;
  if(st.result.state==='failed')throw Error(action+' failed '+st.result.error);
  await new Promise(r=>setTimeout(r,50));
 }
 throw Error(action+' job timed out');
}
(async()=>{
 assert.equal(tunnel.CERTIFICATE_WIZARD_RELEASE_VERIFIED,undefined);
 assert.equal(tunnel.CASCADE_RELEASE_VERIFIED,true);assert.equal(tunnel.DIRECT_CASCADE_RELEASE_VERIFIED,false);
 assert.equal(isMaintenanceAdmin({role:'ADMIN',uuid:'fixture',username:'admin'}),true);
 assert.equal(isMaintenanceAdmin({role:'API',uuid:'fixture',username:'api'}),false);
 assert.equal(isMaintenanceAdmin(null),false);
 for(const action of ['apply','recover']){
  const payload=action==='apply'?{planId:'a'.repeat(32)}:{operationId:'a'.repeat(32)};
  assert.throws(()=>validateMaintenanceRequest({action:prefix+action,payload}),MaintenanceInputError);
  assert.equal(validateMaintenanceRequest({action:prefix+action,payload,confirm:true}).confirm,true);
  assert.equal((await raw(prefix+action,payload)).ok,false);
 }
 assert.throws(()=>validateMaintenanceRequest({action:prefix+'plan',payload:{...spec,sshCommand:'bad'}}),MaintenanceInputError);
 assert.throws(()=>validateMaintenanceRequest({action:prefix+'plan',payload:{...spec,bridgePort:spec.tunnelPort}}),MaintenanceInputError);
 assert.throws(()=>validateMaintenanceRequest({action:prefix+'plan',payload:{...spec,squadUuids:[fakeId(8),fakeId(8)]}}),MaintenanceInputError);
 for(const action of ['tunnels.direct.catalog','tunnels.management.catalog','certificates.apply','shell.exec']){
  assert.throws(()=>validateMaintenanceRequest({action,payload:{},confirm:true}),MaintenanceInputError);
 }
 const caps=await call('capabilities');assert.equal(caps.ok,true);
 assert(tunnel.CASCADE_ACTIONS.every(a=>caps.result.supportedActions.includes(a)));
 assert(!caps.result.supportedActions.some(a=>a.startsWith('tunnels.direct.')||a.startsWith('tunnels.management.')));
 const cat=await job(prefix+'catalog');assert.equal(cat.status,'ok');assert.equal(cat.nodes.length,2);
 let plan=await job(prefix+'plan',spec);assert.equal(plan.status,'ok');assert(/^[a-f0-9]{32}$/.test(plan.planId));
 const res=await job(prefix+'apply',{planId:plan.planId},true);
 assert.equal(res.status,'ok');assert.equal(res.tunnelProbe,true);assert.equal(res.vlessProbe,true);
 assert.equal(res.mode,'reverse');assert.equal(res.remark,spec.remark);
 const current=await job(prefix+'status',{operationId:res.operationId});assert.equal(current.status,'ok');assert.equal(current.tunnelHealthy,true);assert.equal(current.hostPublished,true);
 const again=await job(prefix+'apply',{planId:plan.planId},true);assert.equal(again.status,'error');assert.equal(again.rollback,'not_needed');
 const after=await job(prefix+'catalog');assert.equal(after.managedCascades.length,1);
 console.log('ACTUAL_BACKEND_TRANSPORT_HOST_REGISTERED_GATE_ASYNC_PLAN_APPLY_STATUS_AND_CONFIRMATION_OK');
})().catch(e=>{console.error(e.message);process.exitCode=1});
