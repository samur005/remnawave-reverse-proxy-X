const assert=require('node:assert/strict')
const fs=require('node:fs')
const path=require('node:path')
const Module=require('node:module')
const http=require('node:http')
const crypto=require('node:crypto')
require('reflect-metadata')
const ts=require('typescript')
const root=path.dirname(__dirname), dist=path.join(__dirname,'dist')
const sourceFiles=["src/modules/maintenance/maintenance.transport.ts","src/modules/maintenance/tunnels.contract.ts","src/modules/maintenance/maintenance.controller.ts","libs/contract/constants/roles/role.ts","src/common/guards/jwt-guards/def-jwt-guard.ts","src/common/guards/roles/roles.guard.ts","src/common/decorators/get-jwt-payload/get-jwt-payload.ts","src/common/decorators/roles/roles.ts","src/common/request-auth/request-auth.service.ts","src/common/exception/http-exeception-with-error-code.type.ts","src/modules/admin/queries/get-admin-by-username/get-admin-by-username.query.ts","src/modules/api-tokens/queries/get-token-by-uuid/get-token-by-uuid.query.ts","libs/contract/constants/headers/headers.constants.ts","libs/contract/constants/errors/errors.ts"]
for(const rel of sourceFiles){
    const src=path.join(__dirname,rel)
    const result=ts.transpileModule(fs.readFileSync(src,'utf8'),{fileName:src,
        compilerOptions:{target:ts.ScriptTarget.ES2022,module:ts.ModuleKind.CommonJS,esModuleInterop:true,
            experimentalDecorators:true,emitDecoratorMetadata:!src.endsWith('request-auth.service.ts')},
        reportDiagnostics:true})
    if((result.diagnostics||[]).some(d=>d.category===ts.DiagnosticCategory.Error))throw Error('fixture compile failed')
    const out=path.join(dist,rel.replace(/\.ts$/,'.js'))
    fs.mkdirSync(path.dirname(out),{recursive:true});fs.writeFileSync(out,result.outputText)
}
const at=p=>path.join(dist,p)
const constants=at('fixture-constants.cjs')
fs.writeFileSync(constants,"module.exports={...require('./libs/contract/constants/roles/role.js'),...require('./libs/contract/constants/headers/headers.constants.js'),...require('./libs/contract/constants/errors/errors.js')}\n")
const alias={
    '@contract/constants':constants,
    '@libs/contracts/constants':constants,
    '@common/decorators/get-jwt-payload':at('src/common/decorators/get-jwt-payload/get-jwt-payload.js'),
    '@common/decorators/roles/roles':at('src/common/decorators/roles/roles.js'),
    '@common/guards/jwt-guards/def-jwt-guard':at('src/common/guards/jwt-guards/def-jwt-guard.js'),
    '@common/guards/roles/roles.guard':at('src/common/guards/roles/roles.guard.js'),
    '@common/request-auth/request-auth.service':at('src/common/request-auth/request-auth.service.js'),
    '@common/exception/http-exeception-with-error-code.type':at('src/common/exception/http-exeception-with-error-code.type.js'),
    '@modules/admin/queries/get-admin-by-username':at('src/modules/admin/queries/get-admin-by-username/get-admin-by-username.query.js'),
    '@modules/api-tokens/queries/get-token-by-uuid':at('src/modules/api-tokens/queries/get-token-by-uuid/get-token-by-uuid.query.js'),
}
const original=Module._resolveFilename
Module._resolveFilename=function(spec,parent,isMain,options){return original.call(this,alias[spec]||spec,parent,isMain,options)}
const { NestFactory }=require('@nestjs/core')
const { Module: NestModule }=require('@nestjs/common')
const { JwtService }=require('@nestjs/jwt')
const { MaintenanceController }=require(at('src/modules/maintenance/maintenance.controller.js'))
const { MaintenanceTransport, MAINTENANCE_SOCKET }=require(at('src/modules/maintenance/maintenance.transport.js'))
const { JwtDefaultGuard }=require(alias['@common/guards/jwt-guards/def-jwt-guard'])
const { RolesGuard }=require(alias['@common/guards/roles/roles.guard'])
const { RequestAuthService }=require(alias['@common/request-auth/request-auth.service'])
const { ROLE, REMNAWAVE_CLIENT_TYPE_HEADER, REMNAWAVE_CLIENT_TYPE_BROWSER }=require(constants)
const adminId='7e234a94-c8f5-4e16-b25b-698d4ffe8b66'
const apiId='39b994df-44c2-42fa-9652-dd927a18034a'
const username='synthetic-admin'
const jwt=new JwtService({secret:crypto.randomBytes(32).toString('hex')})
const cache={get:async()=>null,set:async()=>undefined}
const queryBus={execute:async query=>{
    if(query.constructor.name==='GetAdminByUsernameQuery')return query.username===username&&query.role===ROLE.ADMIN?{isOk:true,response:{uuid:adminId}}:{isOk:false}
    if(query.constructor.name==='GetTokenByUuidQuery')return query.uuid===apiId?{isOk:true,response:{scopes:[]}}:{isOk:false}
    throw Error('unexpected fixture DB query')
}}
const auth=new RequestAuthService(jwt,cache,queryBus)
let forwarded=0
const transport=new MaintenanceTransport((options,onResponse)=>{
    assert.equal(options.socketPath,MAINTENANCE_SOCKET)
    assert.equal(options.hostname,undefined)
    assert.equal(options.path,'/execute')
    forwarded++
    return http.request({...options,socketPath:path.join(root,'run','daemon.sock')},onResponse)
})
class FixtureModule {}
NestModule({controllers:[MaintenanceController],providers:[
    {provide:MaintenanceTransport,useValue:transport},
    {provide:RequestAuthService,useValue:auth},
    JwtDefaultGuard,RolesGuard
]})(FixtureModule)
const apiSock=path.join(root,'run','api.sock')
const adminToken=jwt.sign({role:ROLE.ADMIN,uuid:adminId,username},{expiresIn:120})
const apiToken=jwt.sign({role:ROLE.API,uuid:apiId,username:'synthetic-api'},{expiresIn:120})
const wrongAdmin=jwt.sign({role:ROLE.ADMIN,uuid:apiId,username},{expiresIn:120})
const browserHeaders={Authorization:'Bearer '+adminToken,[REMNAWAVE_CLIENT_TYPE_HEADER]:REMNAWAVE_CLIENT_TYPE_BROWSER}
function call(body,headers={}){
    return new Promise((resolve,reject)=>{
        const bytes=JSON.stringify(body)
        const req=http.request({socketPath:apiSock,method:'POST',path:'/api/maintenance/execute',headers:{'Content-Type':'application/json','Content-Length':Buffer.byteLength(bytes),...headers}},res=>{
            let out='';res.setEncoding('utf8');res.on('data',x=>out+=x);res.on('end',()=>{try{resolve({status:res.statusCode,body:JSON.parse(out)})}catch(e){reject(e)}})
        })
        req.on('error',reject);req.setTimeout(4000,()=>req.destroy(Error('fixture HTTP timeout')));req.end(bytes)
    })
}
async function job(action,payload={},confirm=false){
    const initial=await call({action,payload,confirm},browserHeaders);assert.equal(initial.status,200);assert.equal(initial.body.ok,true)
    const id=initial.body.result.jobId;assert.match(id,/^[a-f0-9]{32}$/)
    for(let i=0;i<100;i++){
        const s=await call({action:'job.status',payload:{id}},browserHeaders);assert.equal(s.status,200);assert.equal(s.body.ok,true)
        const result=s.body.result
        if(result.state==='succeeded'||result.state==='failed')return result
        await new Promise(r=>setTimeout(r,25))
    }
    throw Error('fixture job timeout')
}
async function main(){
    const app=await NestFactory.create(FixtureModule,{logger:false})
    app.setGlobalPrefix('api')
    try{
        await app.listen(apiSock)
        fs.chmodSync(apiSock,0o600)
        const catalogReq={action:'netbird.setup.catalog',payload:{}}
        for(const [headers,status] of [
            [{},401],
            [{Authorization:'Bearer invalid',[REMNAWAVE_CLIENT_TYPE_HEADER]:REMNAWAVE_CLIENT_TYPE_BROWSER},401],
            [{Authorization:'Bearer '+apiToken,[REMNAWAVE_CLIENT_TYPE_HEADER]:REMNAWAVE_CLIENT_TYPE_BROWSER},403],
            [{Authorization:'Bearer '+adminToken},403],
            [{Authorization:'Bearer '+wrongAdmin,[REMNAWAVE_CLIENT_TYPE_HEADER]:REMNAWAVE_CLIENT_TYPE_BROWSER},403],
        ]){
            const count=forwarded;const r=await call(catalogReq,headers);assert.equal(r.status,status);assert.equal(forwarded,count)
        }
        console.log('ACTUAL_JWT_AND_ADMIN_ROLE_DENIALS_PASS')
        const cat=await job('netbird.setup.catalog');assert.equal(cat.state,'succeeded')
        assert.equal(cat.result.joinEnabled,false);assert.equal(cat.result.fixedOriginJoinEnabled,false)
        console.log('ACTUAL_AUTHENTICATED_DAEMON_CATALOG_JOIN_GATES_FALSE_PASS')
        const plan={includePanel:true,nodeUuids:[],join:true,managementUrl:'https://mesh.example.net',fixedOriginIp:'8.8.4.4'}
        for(const bad of [{...plan,fixedOriginIp:'127.0.0.1'},{...plan,fixedOriginIp:undefined},{...plan,managementUrl:'https://mesh.example.net/'},{...plan,includePanel:false}]){
            const count=forwarded;const r=await call({action:'netbird.setup.plan',payload:bad},browserHeaders)
            assert.equal(r.status,400);assert.equal(forwarded,count)
        }
        console.log('ACTUAL_API_FIXED_ORIGIN_INPUT_REFUSALS_PASS')
        const preview=await job('netbird.setup.plan',plan);assert.equal(preview.state,'succeeded')
        assert.equal(preview.result.join,true);assert.equal(preview.result.fixedOriginIp,plan.fixedOriginIp);assert.equal(preview.result.managementUrl,plan.managementUrl)
        assert.equal(preview.result.applyEnabled,false);assert.equal(preview.result.state,'planned')
        assert.equal(preview.result.targets.length,1);assert.equal(preview.result.targets[0].needsKey,true)
        console.log('ACTUAL_AUTHENTICATED_DAEMON_FIXED_ORIGIN_PLAN_ECHO_GATE_FALSE_PASS')
        const syntheticKey='synthetic-one-time-fixture-123456'
        const apply={planId:preview.result.planId,setupKeys:{panel:syntheticKey}}
        const count=forwarded;const denied=await call({action:'netbird.setup.apply',payload:apply},browserHeaders);assert.equal(denied.status,400);assert.equal(forwarded,count)
        const result=await job('netbird.setup.apply',apply,true);assert.equal(result.state,'failed');assert.ok(!JSON.stringify(result).includes(syntheticKey))
        const final=await job('netbird.setup.status',{planId:preview.result.planId})
        assert.equal(final.state,'succeeded');assert.equal(final.result.state,'planned');assert.equal(final.result.applyEnabled,false)
        assert.ok(!JSON.stringify(final).includes(syntheticKey))
        console.log('ACTUAL_CONFIRMED_JOIN_GATE_REFUSAL_AND_NO_KEY_LEAK_PASS')
    }finally{
        await app.close()
        fs.writeFileSync(path.join(root,'run','stop'),'')
    }
}
if(process.argv.includes('--compile-only'))console.log('AUTH_FIXTURE_EXACT_MODULE_IMPORTS_PASS')
else main().catch(e=>{console.error('fixture failed:',e?.message||'unknown');process.exitCode=1})
