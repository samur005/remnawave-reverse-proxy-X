/*
 * Real subscription-page-X application bootstrap/render regression fixture.
 * Run INSIDE an isolated fresh container, with --network none and no real
 * config files, tokens, panel, published ports or production volumes.
 * Requires the same locally installed immutable image as production.
 */
'use strict';
const assert=require('node:assert/strict');
const http=require('node:http');
const {spawn}=require('node:child_process');
const crypto=require('node:crypto');
const mode=process.argv[2]||'standard';
assert(['standard','orion'].includes(mode));
const configId='00000000-0000-0000-0000-000000000000';
const shortId='rwxfixturetest';
const title='RWX SYNTHETIC FIXTURE';
const config={
    version:'1',locales:['en'],
    brandingSettings:{title,logoUrl:'',supportUrl:'https://example.invalid/support'},
    uiConfig:{subscriptionInfoBlockType:'expanded',installationGuidesBlockType:'cards'},
    baseSettings:{metaTitle:title,metaDescription:'RWX TEST DESCRIPTION',showConnectionKeys:true,hideGetLinkButton:false},
    baseTranslations:Object.fromEntries([
        'installationGuideHeader','connectionKeysHeader','linkCopied','linkCopiedToClipboard','getLink','scanQrCode','scanQrCodeDescription',
        'copyLink','name','status','active','inactive','expires','bandwidth','scanToImport','expiresIn','expired','unknown','indefinitely'
    ].map(key=>[key,{en:key}])),
    svgLibrary:{Fixture:'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16"><circle cx="8" cy="8" r="6"/></svg>'},
    platforms:{android:{displayName:{en:'Android'},svgIconKey:'Fixture',apps:[
        {name:'Fixture Client',svgIconKey:'Fixture',featured:true,blocks:[]}
    ]}}
};
const configRow={uuid:configId,viewPosition:0,name:'Default',tags:[],config};
const build={time:'fixture',number:'fixture'};
const metadata={response:{version:'3.4.11',build,git:{
    backend:{commitSha:'fixture',branch:'fixture',commitUrl:'https://example.invalid'},
    frontend:{commitSha:'fixture',commitUrl:'https://example.invalid'}
}}};
const subscription={response:{isFound:true,
    user:{username:'synthetic-fixture-user',userStatus:'ACTIVE',expiresAt:'2027-01-01T00:00:00Z',trafficUsed:'1 B',trafficLimit:'10 MB'},
    links:['vless://11111111-2222-4333-8444-555555555555@example.invalid:443#synthetic'],ssConfLinks:{},
    subscriptionUrl:'https://example.invalid/rwxfixturetest'
}};
const counts=new Map();
const responses={
    '/api/system/metadata':metadata,
    '/api/subscription-page-configs':{response:{total:1,configs:[configRow]}},
    ['/api/subscription-page-configs/'+configId]:{response:configRow},
    ['/api/sub/'+shortId+'/info']:subscription,
    ['/api/subscriptions/subpage-config/'+shortId]:{response:{subpageConfigUuid:configId,webpageAllowed:true}},
};
const server=http.createServer((req,res)=>{
    const pathname=new URL(req.url,'http://127.0.0.1').pathname.replace(/\/$/,'');
    counts.set(pathname,(counts.get(pathname)||0)+1);
    const value=responses[pathname];
    res.setHeader('content-type','application/json');
    if(!value){res.statusCode=404;res.end('{}');return;}
    res.end(JSON.stringify(value));
});
const listen=()=>new Promise((resolve,reject)=>{server.once('error',reject);server.listen(38016,'127.0.0.1',resolve)});
let child, logs='';
async function main(){
    await listen();
    child=spawn(process.execPath,['/opt/app/dist/main.js'],{
        cwd:'/opt/app',
        env:{PATH:'/usr/local/bin:/usr/bin:/bin',NODE_ENV:'production',APP_PORT:'38017',
            REMNAWAVE_PANEL_URL:'http://127.0.0.1:38016',REMNAWAVE_API_TOKEN:'synthetic-no-real-token',
            INTERNAL_JWT_SECRET:crypto.randomBytes(64).toString('hex'),SUBPAGE_CONFIG_UUID:configId,TRUST_PROXY:'1',
            MARZBAN_LEGACY_LINK_ENABLED:'false',HOME:'/tmp',NODE_OPTIONS:'--max-old-space-size=256'},
        stdio:['ignore','pipe','pipe']
    });
    for(const stream of [child.stdout,child.stderr])stream.on('data',buf=>{logs=(logs+buf.toString()).slice(-8000)});
    const origin='http://127.0.0.1:38017';
    let ready=false;
    for(let i=0;i<60;i++){
        if(child.exitCode!==null)break;
        try{
            const r=await fetch(origin+'/internal/health',{signal:AbortSignal.timeout(1500)});
            if(r.ok&&await r.text()==='OK'){ready=true;break;}
        }catch{}
        await new Promise(resolve=>setTimeout(resolve,500));
    }
    assert(ready,'actual app did not become healthy');
    const headers={'User-Agent':'Mozilla/5.0 Android Fixture','X-Forwarded-For':'192.0.2.2','X-Forwarded-Proto':'https',Accept:'text/html'};
    const page=await fetch(origin+'/'+shortId,{headers,signal:AbortSignal.timeout(5000)});
    assert.equal(page.status,200);
    const html=await page.text();
    assert(html.includes(title),'template did not render metadata');
    assert(html.includes(Buffer.from(JSON.stringify(subscription)).toString('base64')),'template did not embed synthetic subscription');
    if(mode==='orion')assert(html.includes('Orion based on legiz-ru/Orion')&&html.includes("connect-src 'self'"));
    else assert(html.includes('id="sbpg"'),'stock frontend not detected');
    const cookie=page.headers.get('set-cookie')?.split(';')[0];
    assert(cookie?.startsWith('session='),'no synthetic page session');
    const cfg=await fetch(origin+'/assets/.app-config-v2.json',{headers:{...headers,Cookie:cookie,Accept:'application/json'},signal:AbortSignal.timeout(5000)});
    assert.equal(cfg.status,200);
    assert.equal((await cfg.json()).baseSettings.metaTitle,title);
    for(const endpoint of Object.keys(responses))assert(counts.get(endpoint),`expected mock call: ${endpoint}`);
    assert([...counts.keys()].every(key=>Object.hasOwn(responses,key)),'unexpected mock API call');
    console.log('RWX_ISOLATED_PAGE_RENDER_OK '+mode);
}
main().catch(e=>{console.error('Fixture failure:',e.message);console.error(logs);console.error('Synthetic API paths:',[...counts.keys()]);process.exitCode=1;})
    .finally(async()=>{if(child&&child.exitCode===null){child.kill('SIGTERM');await new Promise(r=>{const t=setTimeout(()=>{child.kill('SIGKILL');r()},3000);child.once('exit',()=>{clearTimeout(t);r()})})}server.close();});
