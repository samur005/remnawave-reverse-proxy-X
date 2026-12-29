// Isolated internal DB/CAS and local queue admission proof, not a production coordinator.
import assert from 'node:assert/strict';
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { createSign } from 'node:crypto';
import { setTimeout as sleep } from 'node:timers/promises';
import { Queue, Worker } from 'bullmq';
import { PrismaService } from './src/common/database/prisma.service';
import { ManagedBrokerProvider } from './src/common/axios/managed-broker-provider';
import { ManagedLifecycleRepository } from './src/common/axios/managed-lifecycle-repository';
import { ManagedRouteRepository } from './src/common/axios/managed-route-repository';
import { ManagedRouteManager, digest } from './src/common/axios/managed-route-core';
import { probePinnedHealth } from './src/common/axios/managed-health-transport';
import { LocalAdmission, assertRuntimeWriterFenceQualified } from './src/common/management/local-admission';
import { LocalWorkerDrain } from './src/common/management/local-worker-drain';
import { PlainRecoveryLedger } from './src/common/management/plain-recovery-ledger';
import { openVerifiedManagedIpc } from './src/common/axios/managed-route-ipc';

const root=process.argv[2], stage=process.argv[3];
const pem=(p:string)=>readFileSync(join(root,p),'utf8');
const mtls={ca:pem('ca.crt'),cert:pem('client.crt'),key:pem('client.key')};
const h=Buffer.from(JSON.stringify({alg:'RS256',typ:'JWT'})).toString('base64url');
const p=Buffer.from(JSON.stringify({uuid:null,username:null,role:'api',iat:Math.floor(Date.now()/1000),exp:Math.floor(Date.now()/1000)+600})).toString('base64url');
const signed=h+'.'+p;
const auth='Bearer '+signed+'.'+createSign('RSA-SHA256').update(signed).sign(pem('jwt.key')).toString('base64url');
const health=(target:any)=>probePinnedHealth(target,auth,mtls,undefined,3000);
const db=new PrismaService(), repo=new ManagedRouteRepository(db), life=new ManagedLifecycleRepository(db), provider=new ManagedBrokerProvider();
const manager=()=>new ManagedRouteManager(repo,provider,{probe:health});
const cfg=(n:number)=>JSON.parse(pem('node'+n+'.json'));
const u1=cfg(1).nodeUuid,u2=cfg(2).nodeUuid;
function deferred<T=void>(){let resolve!:(value:T)=>void;const promise=new Promise<T>(r=>resolve=r);return {promise,resolve};}
async function state(m:ManagedRouteManager,n:number,mode:string){
  const s=await m.snapshot(cfg(n).nodeUuid);assert.equal(s?.mode,mode);assert.ok(s?.generation);return s!;
}
async function routeHealth(m:ManagedRouteManager,id:string){
  return m.routeRequestWithAdmission(id,5000,'read',r=>health({address:r.address,port:r.port,pin:r.pin,proxy:r.proxy}),()=>{throw Error('admission unexpectedly denied');});
}
const jsonify=(x:any)=>JSON.stringify(x,(_,v)=>typeof v==='bigint'?v.toString():v);
async function subscriberSnapshot(){
  // Nonempty representative actual subscription rows and related profile/
  // host mappings. No API subscription rendering/issuance is asserted here.
  return jsonify({
    users:await db.users.findMany({where:{username:'rwx_lab_subscriber'}}),
    profiles:await db.configProfiles.findMany({where:{name:{startsWith:'rwx_lab_'}},orderBy:{name:'asc'}}),
    hosts:await db.hosts.findMany({where:{remark:{startsWith:'rwx_lab_'}},orderBy:{remark:'asc'}}),
    mappings:await db.hostsToNodes.findMany({where:{nodeUuid:{in:[u1,u2]}},orderBy:{nodeUuid:'asc'}}),
    squads:await db.internalSquads.findMany({where:{name:'rwx_lab_squad'}}),
    members:await db.internalSquadMembers.findMany({where:{user:{username:'rwx_lab_subscriber'}}}),
    nodeFields:await db.nodes.findMany({where:{uuid:{in:[u1,u2]}},select:{uuid:true,address:true,port:true,activeConfigProfileUuid:true,isDisabled:true},orderBy:{uuid:'asc'}}),
  });
}
async function seed(){
  const subscriber=await db.users.create({data:{username:'rwx_lab_subscriber',shortUuid:'rwxLab001',expireAt:new Date(Date.now()+86400000),trojanPassword:'fixture-only',vlessUuid:'aaaaaaaa-1111-4111-8111-000000000001',ssPassword:'fixture-only'}});
  const squad=await db.internalSquads.create({data:{name:'rwx_lab_squad'}});
  await db.internalSquadMembers.create({data:{internalSquadUuid:squad.uuid,userId:subscriber.id}});
  for(const n of [1,2]){
    const c=cfg(n);
    const profile=await db.configProfiles.create({data:{name:'rwx_lab_'+n,config:{inbounds:[{tag:'rwx-lab'+n,protocol:'vless',port:14443}],outbounds:[{tag:'direct',protocol:'freedom'}]}}});
    await db.nodes.create({data:{uuid:c.nodeUuid,name:'rwx_lab_'+n,address:c.address,port:2222,activeConfigProfileUuid:profile.uuid}});
    const host=await db.hosts.create({data:{remark:'rwx_lab_'+n,address:c.address,port:14443,configProfileUuid:profile.uuid}});
    await db.hostsToNodes.create({data:{hostUuid:host.uuid,nodeUuid:c.nodeUuid}});
  }
  const snapshot=await subscriberSnapshot();assert.ok(snapshot.includes('rwx_lab_subscriber'));writeFileSync(join(root,'subscriber-snapshot.json'),snapshot,{mode:0o600});
}
async function init(){
  await seed();
  await new PlainRecoveryLedger(db).assertAdmissionReady();
  // Exact SQL lifecycle primitive only; this real isolated database has no
  // live fleet or other clients. No forged fleet report, no IPC commissioning
  // gate bypass. The fixture itself is the explicit test authority.
  for(const n of [1,2]){
    const c=cfg(n),other=cfg(3-n);
    const b=await provider.get(c.nodeUuid), s=await life.readLifecycle(c.nodeUuid);
    assert.ok(s&&s.row.generation===null);
    const target={address:c.address,port:2222,pin:c.pin,proxy:null};
    assert.equal(await health(target),'verified');
    assert.equal(await health({...target,proxy:b.privateUrl()}),'verified');
    assert.equal(await life.commitLifecycle({...s,revision:'999999'},'enroll',c.pin,digest(b.marker),Date.now()+15000),false);
    if(n===2)assert.equal(await life.commitLifecycle(s,'enroll',other.pin,digest(b.marker),Date.now()+15000),false);
    assert.equal(await life.commitLifecycle(s,'enroll',c.pin,digest(b.marker),Date.now()+15000),true);
    assert.equal(await life.commitLifecycle(s,'enroll',c.pin,digest(b.marker),Date.now()+15000),false);
    await state(manager(),n,'direct');
  }
  assert.throws(()=>assertRuntimeWriterFenceQualified(),/Maintenance admission unavailable/);
  await assert.rejects(openVerifiedManagedIpc({} as any,{} as any),/Maintenance admission unavailable/);
  const m=manager();
  assert.equal(await routeHealth(m,u1),'verified');
  assert.equal(await routeHealth(m,u2),'verified');
  writeFileSync(join(root,'enrolled-before-migration.json'),jsonify([await life.readLifecycle(u1),await life.readLifecycle(u2)]),{mode:0o600});
  console.log('ACTUAL_DB_LIFECYCLE_AND_PRODUCTION_FENCE_REFUSAL_OK');
}
async function expiryWhileWaiting(){
  const m=manager(),s=await state(m,2,'direct');
  assert.notEqual(process.env.RWX_EXPECT_LEGACY_EXPIRY,'1');
  assert.equal(jsonify([await life.readLifecycle(u1),await life.readLifecycle(u2)]),pem('enrolled-before-migration.json'));
  const acl=await db.$queryRaw<{oldGone:boolean,newPrivate:boolean}[]>`SELECT pg_catalog.to_regprocedure('public.rwx_management_route_cas(uuid,text,text,bigint,text,text)') IS NULL AS "oldGone", coalesce((SELECT NOT EXISTS(SELECT 1 FROM pg_catalog.aclexplode(coalesce(p.proacl,pg_catalog.acldefault('f',p.proowner))) a WHERE a.grantee=0 AND a.privilege_type='EXECUTE') FROM pg_catalog.pg_proc p WHERE p.oid=pg_catalog.to_regprocedure('public.rwx_management_route_cas(uuid,text,text,bigint,text,text,bigint)')),false) AS "newPrivate"`;
  assert.deepEqual(acl,[{oldGone:true,newPrivate:true}]);
  const marker=(await provider.get(u2)).marker;
  assert.equal(await repo.cas(s,null,marker,Date.now()-1000),null);
  assert.equal(await repo.cas(s,null,marker,Date.now()+60000),null);
  assert.equal((await m.snapshot(u2))?.generation,s.generation);
  console.log('REAL_EXISTING_ENROLLED_ROWS_PRESERVED_AND_UNBOUNDED_SQL_REMOVED');
  const probe=await m.probe(s,'reverse');assert.equal(probe.health,'verified');assert.ok(probe.proof);
  const proofAt=Date.now(),entered=deferred(),release=deferred();
  const held=m.routeRequestWithAdmission(u2,45000,'read',async r=>{
    assert.equal(r.proxy,null);entered.resolve();await release.promise;return 'released';
  },()=>{throw Error('admission denied');});
  await entered.promise;
  let pending:Promise<boolean>|undefined;
  try{
    // Actual wall time, not a mocked clock. Enter CAS before proof expiration.
    await sleep(28000);
    const age=Date.now()-proofAt;
    assert.ok(age>=28000&&age<29500,'fixture missed pre-expiry CAS window');
    let settled=false;
    pending=m.compareAndSet(s,'reverse',probe.proof).then(v=>{settled=true;return v;});
    // Observe the actual PostgreSQL row-lock wait, not only a timer.
    let waiting=false;
    for(let i=0;i<20;i++){
      const rows=await db.$queryRaw<{waiting:boolean}[]>`SELECT EXISTS (
        SELECT 1 FROM pg_stat_activity WHERE pid<>pg_backend_pid()
        AND wait_event_type='Lock' AND query LIKE '%rwx_management_route_cas%'
      ) AS waiting`;
      if(rows[0]?.waiting){waiting=true;break;}
      await sleep(50);
    }
    assert.equal(waiting,true,'CAS did not reach SQL lock wait');
    const delay=31500-(Date.now()-proofAt);
    if(delay>0)await sleep(delay);
    assert.equal(settled,false,'CAS did not wait on row admission');
  }finally{release.resolve();await held;}
  assert.ok(pending);
  const result=await pending;
  assert.ok(Date.now()-proofAt>30000);
  if(process.env.RWX_EXPECT_LEGACY_EXPIRY==='1'){
    assert.equal(result,true,'baseline no longer reproduces expiry gap');
    const changed=await state(m,2,'reverse');
    assert.equal(BigInt(changed.generation!),BigInt(s.generation!)+1n);
    console.log('LEGACY_EXPIRED_HEALTH_PROOF_APPLIED_AFTER_REAL_ROW_LOCK');
    const fresh=await m.probe(changed,'direct');
    assert.equal(fresh.health,'verified');assert.ok(fresh.proof);
    assert.equal(await m.compareAndSet(changed,'direct',fresh.proof),true);
  }else{
    assert.equal(result,false,'expired proof changed a route after SQL lock wait');
    const after=await state(m,2,'direct');assert.equal(after.generation,s.generation);
    assert.equal(await m.compareAndSet(s,'reverse',probe.proof),false);
    console.log('EXPIRED_HEALTH_PROOF_REJECTED_AFTER_REAL_ROW_LOCK');
  }
  assert.equal(await routeHealth(m,u2),'verified');
}

async function directDrop(){
  const m=manager(),snapshot=await state(m,1,'direct');
  const direct=await m.probe(snapshot,'direct');assert.equal(direct.health,'unreachable');assert.equal(direct.proof,undefined);
  const reverse=await m.probe(snapshot,'reverse');assert.equal(reverse.health,'verified');assert.ok(reverse.proof);
  // Proof belongs to this manager incarnation. Reconstructed proof, wrong
  // target/UUID/snapshot and restart cannot produce a DB CAS.
  assert.equal(await manager().compareAndSet(snapshot,'reverse',reverse.proof),false);
  assert.equal(await m.compareAndSet({...snapshot,nodeUuid:u2},'reverse',{}),false);
  assert.equal(await m.compareAndSet(snapshot,'reverse',{}),false);
  const entered=deferred(),release=deferred();
  const read=m.routeRequestWithAdmission(u1,10000,'desire',async r=>{
    assert.equal(r.proxy,null);entered.resolve();await release.promise;return 'completed';
  },()=>{throw Error('admission denied');});
  await entered.promise;
  let completed=false;
  const change=m.compareAndSet(snapshot,'reverse',reverse.proof).then(v=>{completed=true;return v;});
  try{
    await sleep(300);
    assert.equal(completed,false,'CAS crossed active row-share admission');
    assert.equal(await routeHealth(m,u2),'verified','unrelated node stalled or changed');
  }finally{release.resolve();}
  assert.equal(await read,'completed');
  assert.equal(await change,true);
  assert.equal(await m.compareAndSet(snapshot,'reverse',reverse.proof),false);
  const next=await state(m,1,'reverse');
  assert.equal(BigInt(next.generation!),BigInt(snapshot.generation!)+1n);
  assert.equal(await (repo.cas as any)(snapshot,null,(await provider.get(u1)).marker,Date.now()+15000),null);
  // Public DB holds a marker only; actual private credentials remain in host
  // record and never in DB/proxy field.
  const node=await db.nodes.findUniqueOrThrow({where:{uuid:u1}});
  assert.equal(node.proxyUrl,(await provider.get(u1)).marker);
  assert.ok(!node.proxyUrl?.includes(cfg(1).password));
  assert.equal(await routeHealth(m,u1),'verified');
  await state(m,2,'direct');
  writeFileSync(join(root,'reverse-generation'),next.generation!,{mode:0o600});
  console.log('REAL_DB_CONCURRENT_ADMISSION_STALE_PROOF_AND_REVERSE_CAS_OK');
}
async function recovered(){
  const m=manager(),snapshot=await state(m,1,'reverse');
  assert.equal(snapshot.generation,pem('reverse-generation'));
  const p=await m.probe(snapshot,'direct');
  assert.equal(p.health,'verified');assert.ok(p.proof);
  assert.equal(await m.compareAndSet(snapshot,'direct',p.proof),true);
  const direct=await state(m,1,'direct');assert.equal(BigInt(direct.generation!),BigInt(snapshot.generation!)+1n);
  assert.equal(await routeHealth(m,u1),'verified');
  // Ordinary manual writer racing after a verified proof wins; stale CAS
  // cannot overwrite the chosen manual proxy or its newer generation.
  const r=await m.probe(direct,'reverse');assert.equal(r.health,'verified');assert.ok(r.proof);
  const manual='socks5://manual.fixture-domain.com:1080';
  await db.nodes.update({where:{uuid:u1},data:{proxyUrl:manual}});
  assert.equal(await m.compareAndSet(direct,'reverse',r.proof),false);
  assert.equal((await db.nodes.findUniqueOrThrow({where:{uuid:u1}})).proxyUrl,manual);
  await state(m,1,'manual');
  // Explicit fixture operator removes their manual proxy. No auto overwrite.
  await db.nodes.update({where:{uuid:u1},data:{proxyUrl:null}});
  await state(m,1,'direct');
  assert.equal(await routeHealth(m,u1),'verified');
  assert.equal(await routeHealth(m,u2),'verified');
  console.log('REAL_DB_NEW_COORDINATOR_DIRECT_RECOVERY_AND_MANUAL_WRITER_REFUSAL_OK');
}
async function reserveDropped(){
  const m=manager(),s=await state(m,1,'direct');
  const r=await m.probe(s,'reverse');
  assert.equal(r.health,'unknown');assert.equal(r.proof,undefined);
  assert.equal(await m.compareAndSet(s,'reverse',{}),false);
  assert.equal(await routeHealth(m,u1),'verified');assert.equal(await routeHealth(m,u2),'verified');
  assert.equal((await m.snapshot(u1))?.generation,s.generation);
  console.log('REAL_DB_RESERVE_DROP_NO_ROUTE_CHANGE_OK');
}
async function queueDrain(){
  const connection={host:'127.0.0.1',port:6379};
  const q=new Queue('rwx-lab-local-admission',{connection});
  const external=new Queue('rwx-lab-local-admission',{connection});
  const entered=deferred(),release=deferred();
  const worker=new Worker('rwx-lab-local-admission',async job=>{
    assert.equal(job.name,'active');entered.resolve();await release.promise;return 'ok';
  },{connection,concurrency:1});
  try{
    await worker.waitUntilReady();
    const admission=new LocalAdmission(),drain=new LocalWorkerDrain([worker],[worker.name]);
    const request=admission.enter('http');
    await admission.runQueue(()=>q.add('active',{fixture:true}));
    await entered.promise;
    admission.seal();
    assert.throws(()=>admission.enter('http'));
    await assert.rejects(admission.runQueue(()=>q.add('forbidden',{})));
    let drained=false;
    const drainPromise=drain.drain(10000).then(()=>{drained=true;});
    await sleep(200);assert.equal(drained,false);
    // Demonstrate missing cross-process/global producer fence. This separate
    // client can still add a job during local seal. Do not enable production.
    await external.add('unfenced-external',{fixture:true});
    assert.equal(await q.getWaitingCount(),1);
    assert.equal(admission.localIdle(),false);
    request();release.resolve();
    await drainPromise;
    assert.equal(drain.localDrained(),true);assert.equal(admission.localIdle(),true);
    assert.equal(await q.getWaitingCount(),1);
    assert.equal(await q.getCompletedCount(),1);
    console.log('REAL_VALKEY_LOCAL_DRAIN_PRESERVES_QUEUE_GLOBAL_FENCE_STILL_MISSING');
  }finally{release.resolve();await worker.close();await q.obliterate({force:true});await q.close();await external.close();}
}
async function main(){
  await db.$connect();
  try{
    if(stage==='initialize')await init();
    else if(stage==='expiry')await expiryWhileWaiting();
    else if(stage==='direct-drop')await directDrop();
    else if(stage==='recovered')await recovered();
    else if(stage==='ssh-drop')await reserveDropped();
    else if(stage==='broker-restarted'||stage==='reconnected'){
      const m=manager();for(const n of [1,2]){
        const s=await state(m,n,'direct');assert.equal((await m.probe(s,'reverse')).health,'verified');assert.equal(await routeHealth(m,cfg(n).nodeUuid),'verified');
      }
      if(stage==='broker-restarted')await queueDrain();
    }else throw Error('unknown stage');
    assert.equal(await subscriberSnapshot(),pem('subscriber-snapshot.json'));
    console.log('REAL_DB_SUBSCRIPTION_ROWS_UNCHANGED_'+stage.toUpperCase().replaceAll('-','_')+'_OK');
  }finally{await db.$disconnect();}
}
void main().catch(e=>{console.error(e instanceof Error?e.name+': '+e.message:'fixture failed');process.exitCode=1;});
