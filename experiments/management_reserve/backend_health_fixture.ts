// Run from exact checked-out backend-X source under Node, only in disposable lab.
import assert from 'node:assert/strict';
import { readFileSync, writeFileSync, chmodSync, unlinkSync } from 'node:fs';
import { join } from 'node:path';
import { randomBytes, createSign } from 'node:crypto';
import { ManagedBrokerProvider } from './src/common/axios/managed-broker-provider';
import { PrivateCandidates } from './src/common/axios/managed-candidate-attestation';
import { DiagnosticManager, Candidate } from './src/common/axios/managed-diagnostics';
import { bindingFingerprint } from './src/common/axios/managed-lifecycle';
import { digest } from './src/common/axios/managed-route-core';
import { probePinnedHealth } from './src/common/axios/managed-health-transport';

const root=process.argv[2], mode=process.argv[3];
const provider=new ManagedBrokerProvider();
const attest=new PrivateCandidates();
const pem=(p:string)=>readFileSync(join(root,p),'utf8');
const mtls={ca:pem('ca.crt'),cert:pem('client.crt'),key:pem('client.key')};
const jwtPayload=Buffer.from(JSON.stringify({uuid:null,username:null,role:'api',iat:Math.floor(Date.now()/1000),exp:Math.floor(Date.now()/1000)+600})).toString('base64url');
const jwtHeader=Buffer.from(JSON.stringify({alg:'RS256',typ:'JWT'})).toString('base64url');
const signing=jwtHeader+'.'+jwtPayload;
const signature=createSign('RSA-SHA256').update(signing).sign(pem('jwt.key')).toString('base64url');
const authorization='Bearer '+signing+'.'+signature;
const probe=(t:any)=>probePinnedHealth(t,authorization,mtls,undefined,3000);

async function scenario(n:number){
  const c=JSON.parse(pem('node'+n+'.json'));
  const other=JSON.parse(pem('node'+(3-n)+'.json'));
  const broker=await provider.get(c.nodeUuid);
  assert.equal(broker.host,c.brokerHost);
  assert.equal(broker.port,c.brokerPort);
  assert.equal(broker.pin,c.pin);
  assert.equal(broker.nodeUuid,c.nodeUuid);
  const target={address:c.address,port:2222,pin:c.pin,proxy:null};
  const direct=await probe(target);
  const reverse=await probe({...target,proxy:broker.privateUrl()});
  const expectDirect=mode==='direct-drop'&&n===1?'unreachable':'verified';
  const expectReverse=mode==='ssh-drop'&&n===1?'unknown':'verified';
  assert.equal(direct,expectDirect);
  assert.equal(reverse,expectReverse);
  // Credential and identity mismatch must not produce an accepted health result.
  assert.equal(await probe({...target,proxy:broker.privateUrl(),pin:other.pin}),mode==='ssh-drop'&&n===1?'unknown':'identity_error');
  assert.notEqual(await probe({...target,proxy:broker.privateUrl().replace(c.password,'0'.repeat(64))}),'verified');
  assert.notEqual(await probe({...target,proxy:broker.privateUrl(),address:other.address}),'verified');
  assert.notEqual(await probePinnedHealth({...target,proxy:broker.privateUrl()},'Bearer invalid',mtls,undefined,3000),'verified');
  // Actual diagnostic admission/reader/provider/health transport. Lifecycle
  // row is an in-memory fixture and no database writer or commissioning
  // signal is present; only the read-only diagnostic contract is exercised.
  const row={nodeUuid:c.nodeUuid,address:c.address,port:2222,disabled:false,proxy:null,pin:null,brokerDigest:null,generation:null,valid:null};
  const state={row,revision:'1'};
  let locked=false,probes=0;
  const mgr=new DiagnosticManager({
    readLifecycle:async uuid=>uuid===c.nodeUuid?state:null,
    withLifecycleLocked:async(uuid,run)=>{
      assert.equal(uuid,c.nodeUuid);
      assert.equal(locked,false);locked=true;
      try{return await run(state);}finally{locked=false;}
    },
  },attest,provider,{probe:async t=>{assert.equal(locked,true);probes++;return probe(t);}},c.nodeUuid,Date.now()+120000);
  const id=randomBytes(16).toString('hex');
  const candidate:Candidate={version:1,attestationId:id,nodeUuid:c.nodeUuid,revision:'1',address:c.address,generatedAt:Date.now(),pin:c.pin,markerDigest:digest(broker.marker),
    ssh:{verifiedHostKey:c.hostKeyHash,approvedHostKey:c.hostKeyHash,source:'approved-inventory',certificateFromRunningService:true,uniquenessAcrossAllNodes:true},
    topology:{reverseLoopback:true,oneNodeOnly:true,privateBroker:true,peerFirewallVerified:true,noPublicExposure:true,reversePort:c.reversePort,brokerHost:c.brokerHost,brokerPort:c.brokerPort,peerSource:c.peerSource,dedicatedSshKeyFingerprint:c.sshKeyHash},bindingFingerprint:''};
  const file='/run/remnawave-management/candidate-attestations/'+id+'.json';
  function put(a:Candidate){
    a.generatedAt=Date.now();a.bindingFingerprint=bindingFingerprint(a);
    writeFileSync(file,JSON.stringify(a),{mode:0o600});chmodSync(file,0o600);
  }
  try{
    put(candidate);
    assert.deepEqual(await mgr.diagnosticInspect(c.nodeUuid,id),{status:'candidate_only',direct:expectDirect,reserve:expectReverse});
    assert.equal(probes,2);
    // Wrong generation, UUID, or claimed pin cannot induce any probe.
    put({...candidate,revision:'2'});assert.equal((await mgr.diagnosticInspect(c.nodeUuid,id)).status,'refused');
    put({...candidate,nodeUuid:other.nodeUuid});assert.equal((await mgr.diagnosticInspect(c.nodeUuid,id)).status,'refused');
    put({...candidate,pin:other.pin});assert.equal((await mgr.diagnosticInspect(c.nodeUuid,id)).status,'refused');
    put(candidate);assert.equal((await mgr.diagnosticInspect(other.nodeUuid,id)).status,'refused');
    assert.equal(probes,2);
    assert.deepEqual(await mgr.diagnosticSnapshot(c.nodeUuid),{revision:'1',snapshot:{nodeUuid:c.nodeUuid,address:c.address,port:2222,enabled:true,pin:null,generation:null,mode:'unmanaged'},brokerDigest:null,proxyAbsent:true});
  }finally{unlinkSync(file);}
}
async function main(){
  for(const n of [1,2])await scenario(n);
  console.log('ACTUAL_NODE_X_MANAGED_HEALTH_DIAGNOSTIC_'+mode.toUpperCase().replaceAll('-','_')+'_OK');
}
void main().catch(e=>{console.error(e instanceof Error ? e.name+': '+e.message : 'fixture failed');process.exitCode=1;});
