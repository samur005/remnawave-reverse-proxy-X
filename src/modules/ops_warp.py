"""Admin-only WARP Native orchestration for a single enrolled node.

Supports panel-driven installation and uninstallation of the pinned, audited
distillium/warp-native v3.0 release + pinned wgcf v2.3.1 binary (verified by
exact SHA256 before writing or executing anything, without piping curl to sh or
changing DNS), plus service/watchdog management and isolated Xray domain
routing rules.
"""
from __future__ import annotations

import base64
import copy
import json
from pathlib import Path
import re
import shlex
import time
import uuid

import ops_bridge as b
import ops_backup_checker

SUPPORTED={'warp.status','warp.check','warp.plan','warp.apply','warp.recover'}
STATE_DIR=Path('/var/lib/remnawave-maintenance/warp')
TTL=300
TAG='RWX_WARP_OUT'
INTERVALS=(0,5,10,15,30)
OUTBOUND={'tag':TAG,'protocol':'freedom','settings':{'domainStrategy':'ForceIPv4'},
          'streamSettings':{'sockopt':{'interface':'warp','mark':51888,'tcpFastOpen':True}}}
DEFAULT_DOMAINS=['whoer.net','browserleaks.com','2ip.io','2ip.ru']
BASE_KEYS={'active','autostart','watchdogMinutes'}
ALL_OPS=('service','restart','route-add','route-update','route-remove','install','uninstall')
# Only explicit domain suffixes. No regex, geosite, shell or user-defined URL.
DOMAIN=re.compile(r'(?=.{1,253}\Z)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?\Z')
require=b.require


def parse(payload):
    req_keys={'nodeUuid','operation','active','autostart','watchdogMinutes','domains','inbounds'}
    keys=set(payload)
    require(req_keys<=keys<=req_keys|{'keepAccount'},'Некорректные поля WARP.')
    ident=b.uid(payload['nodeUuid']); op=payload['operation']
    require(op in ALL_OPS,'Операция WARP не поддерживается.')
    require(type(payload['active']) is bool and type(payload['autostart']) is bool and type(payload['watchdogMinutes']) is int and payload['watchdogMinutes'] in INTERVALS,'Некорректные параметры службы.')
    keep_account=payload.get('keepAccount',False)
    require(type(keep_account) is bool,'Некорректный параметр keepAccount.')
    require(not keep_account or op=='uninstall','Параметр keepAccount допустим только при удалении WARP.')
    target={k:payload[k] for k in BASE_KEYS}
    require(not target['watchdogMinutes'] or target['active'],'Watchdog разрешён только при запущенном интерфейсе.')
    require(op!='restart' or target['active'],'Нельзя перезапустить отключённый WARP.')
    require(op!='install' or target['active'],'При установке интерфейс WARP должен быть включён.')
    require(op!='uninstall' or (not target['active'] and not target['autostart'] and target['watchdogMinutes']==0),'Для удаления WARP параметры службы должны быть отключены.')
    ds=payload['domains']; ins=payload['inbounds']
    require(isinstance(ds,list) and len(ds)<=32 and isinstance(ins,list) and len(ins)<=64,'Слишком большой список маршрутов.')
    ds2=[]
    for d in ds:
        require(isinstance(d,str) and d==d.strip().lower() and DOMAIN.fullmatch(d) and b.fqdn(d),'Нужны только обычные DNS-имена в нижнем регистре.')
        ds2.append(d)
    ids=[b.uid(i) for i in ins]
    require(len(set(ids))==len(ids) and len(set(ds2))==len(ds2),'Дублирующиеся маршруты.')
    require((op in ('route-add','route-update') and ds2 and ids) or (op not in ('route-add','route-update') and not ds2 and not ids),'Для добавления маршрута укажите домены и входящие подключения.')
    res={'nodeUuid':ident,'operation':op,**target,'domains':ds2,'inbounds':ids}
    if 'keepAccount' in payload or op=='uninstall':res['keepAccount']=keep_account
    return res


def pinned_node(panel, ident):
    row=panel.node(ident)
    require(row and row.get('uuid')==ident,'Нода не найдена.')
    require(row.get('isDisabled') is not True and not row.get('proxyUrl'),'Нода отключена или использует нестандартный адрес управления.')
    addr=b.resolve_node_address(row.get('address'))
    remote=b.Remote(addr,row['address'])
    return row,addr,remote


def ssh_helper(remote, action, **payload):
    path=Path(__file__).with_name('ops_warp_remote.py')
    src=path.read_bytes()
    require(len(src)<65536,'Некорректный модуль WARP.')
    encoded=base64.b64encode(src).decode()
    data=base64.b64encode(json.dumps({'action':action,**payload},separators=(',',':')).encode()).decode()
    # Both quoted strings are base64, code is local root-owned installed module.
    # No server-provided shell commands or arbitrary paths are accepted.
    command=f"set -eu\nprintf '%s' {shlex.quote(encoded)} | base64 -d | python3 - {shlex.quote(data)}"
    timeouts={'install':420,'uninstall':480,'cleanup_partial':480,'apply':100}
    try:
        raw=json.loads(remote.run(command, timeout=timeouts.get(action,45)))
    except (ValueError,b.BridgeError): raise b.BridgeError('SSH или проверка WARP Native не прошли. Изменения не подтверждены.') from None
    require(isinstance(raw,dict),'Не удалось подтвердить состояние WARP.')
    if 'error' in raw:
        msg=raw.get('error')
        raise b.BridgeError(msg if isinstance(msg,str) and msg and len(msg)<=400 else 'Не удалось подтвердить состояние WARP.')
    return raw


def route_config(profile):
    cfg=profile.get('config')
    require(isinstance(cfg,dict) and isinstance(cfg.get('inbounds'),list) and isinstance(cfg.get('outbounds'),list) and
        isinstance(cfg.get('routing'),dict) and isinstance(cfg['routing'].get('rules'),list) and not cfg.get('snippets'),
        'Нужен обычный профиль Xray без snippets.')
    require(all(isinstance(x,dict) for x in cfg['outbounds']+cfg['routing']['rules']),'Некорректные правила Xray.')
    return cfg


def managed_rule(cfg):
    outs=[x for x in cfg['outbounds'] if x.get('tag')==TAG]
    rules=[x for x in cfg['routing']['rules'] if x.get('outboundTag')==TAG]
    if not outs and not rules:return None
    require(outs==[OUTBOUND] and len(rules)==1,'Существующая конфигурация WARP отличается; требуется ручная проверка.')
    rule=rules[0]
    ds=rule.get('domain'); ins=rule.get('inboundTag')
    require(set(rule)=={'type','domain','inboundTag','outboundTag'} and rule['type']=='field' and isinstance(ds,list) and ds and
        all(isinstance(d,str) and d.startswith('domain:') and DOMAIN.fullmatch(d[7:]) for d in ds) and isinstance(ins,list) and ins and all(isinstance(i,str) and i for i in ins),'Маршрут WARP изменён вручную.')
    return rule


def has_warp_outbound(cfg):
    if not isinstance(cfg,dict) or not isinstance(cfg.get('outbounds'),list):
        return False
    return any(x.get('tag') in (TAG,'warp-out') or (x.get('streamSettings') or {}).get('sockopt',{}).get('interface')=='warp'
               for x in cfg['outbounds'] if isinstance(x,dict))


def node_profile_has_warp(panel, row):
    """Check whether the node's assigned profile has any WARP outbound (even if snippets exist)."""
    cp=row.get('configProfile') or {}
    pid=cp.get('activeConfigProfileUuid')
    if not pid:
        return False, None, '—'
    profile=panel.profile(pid)
    cfg=profile.get('config') if isinstance(profile,dict) else None
    return has_warp_outbound(cfg), pid, b.label((profile or {}).get('name'))


def new_config(profile, tags, op, domains):
    old=route_config(profile); cfg=copy.deepcopy(old); rule=managed_rule(cfg)
    if op=='route-remove':
        require(rule is not None,'Маршрут панели WARP не найден.')
        # Only the precisely shaped managed rule/outbound are removed.
        require(sum(1 for x in cfg['routing']['rules'] if TAG in json.dumps(x))==1 and
                TAG not in json.dumps({k:v for k,v in cfg.items() if k not in ('outbounds','routing')}) and
                not any(TAG in json.dumps(x) for x in cfg['outbounds'] if x.get('tag')!=TAG) and
                TAG not in json.dumps({k:v for k,v in cfg['routing'].items() if k!='rules'}),
                'Маршрут WARP используется другими настройками.')
        cfg['routing']['rules'].remove(rule); cfg['outbounds'].remove(OUTBOUND)
    elif op=='route-update':
        require(rule is not None,'Маршрут панели WARP не найден.')
        rule['domain']=['domain:'+d for d in domains];rule['inboundTag']=tags
    elif op=='route-add':
        require(not has_warp_outbound(cfg) and not rule and TAG not in json.dumps(cfg),'В профиле уже существует WARP/объект с зарезервированным именем. Удалите или измените его вручную.')
        # Preserve default routing and all existing explicit rules. At most an
        # exact trailing default DIRECT fallback may be moved after our rule.
        # Existing matching rules are intentionally higher priority.
        outtags={x.get('tag'):x.get('protocol') for x in cfg['outbounds']}
        require(cfg['outbounds'] and cfg['outbounds'][0].get('tag')=='DIRECT' and outtags.get('DIRECT')=='freedom',
                'Первый outbound должен быть обычным DIRECT; правила по умолчанию не изменяются.')
        require(not cfg['routing'].get('balancers'),'Профиль с балансировщиками требует ручной проверки.')
        rules=cfg['routing']['rules']; index=len(rules)
        for i,r in enumerate(rules):
            matchkeys=set(r)-{'type','outboundTag','balancerTag','ruleTag'}
            if not matchkeys or (matchkeys=={'network'} and r.get('network') in ('tcp,udp','udp,tcp')):
                require(i==len(rules)-1 and r.get('outboundTag')=='DIRECT' and not r.get('balancerTag'),
                        'Существующее общее правило перекрывает WARP; менять его автоматически нельзя.')
                index=i
        rules.insert(index,{'type':'field','domain':['domain:'+d for d in domains],'inboundTag':tags,'outboundTag':TAG})
        cfg['outbounds'].append(copy.deepcopy(OUTBOUND))
    return cfg


def profile_info(panel,row, require_exclusive=False):
    a=b.assignment(row); pid=a['activeConfigProfileUuid']
    profile=panel.profile(pid); cfg=route_config(profile)
    bound=[n['uuid'] for n in panel.nodes() if (n.get('configProfile') or {}).get('activeConfigProfileUuid')==pid]
    exclusive=bound==[row['uuid']]
    if require_exclusive: require(exclusive,'Выберите отдельный профиль, закреплённый только за этой нодой.')
    inbounds=[{'uuid':b.uid(i['uuid']),'tag':i['tag']} for i in profile.get('inbounds',[]) if i.get('uuid') in a['activeInbounds'] and isinstance(i.get('tag'),str) and i['tag'] and len(i['tag'])<=128 and all(c.isprintable() for c in i['tag'])]
    return profile,cfg,a,exclusive,inbounds


def catalog(panel,ident,check=False):
    row,addr,rem=pinned_node(panel,ident)
    remote=ssh_helper(rem,'status')
    fields=['installed','configurationSafe','active','autostart','guardActive','guardEnabled','guardLoaded','interface','watchdogMinutes','cronActive','reviewedFiles','watchConfigSafe','manageable','hasAccount','arch','archSupported']
    result={'status':'ok','name':b.label(row.get('name')),'address':addr,'nodeUuid':ident,
            'remote':{k:remote.get(k) for k in fields},'pendingOperations':pending(ident),'defaultDomains':DEFAULT_DOMAINS}
    try:
        profile,cfg,_,exclusive,inbounds=profile_info(panel,row)
        rule=managed_rule(cfg)
        result.update({'profile':b.label(profile.get('name')),'exclusive':exclusive,'inbounds':inbounds,
                       'routeManaged':rule is not None,'routePresent':has_warp_outbound(cfg),
                       'domains':[d[7:] for d in rule['domain']] if rule else [],
                       'routedInbounds':rule['inboundTag'] if rule else []})
    except (b.BridgeError,ValueError,TypeError,KeyError):
        try:
            has_route,_,pname=node_profile_has_warp(panel,row)
        except Exception:
            has_route,pname=None,'—'
        result.update({'profile':pname,'exclusive':False,'routePresent':has_route,'routeManaged':False,'inbounds':[]})
    if check and remote.get('active') and remote.get('guardLoaded'):
        result['probe']=ssh_helper(rem,'probe')
    return result


def snapshot(panel,spec):
    row,addr,rem=pinned_node(panel,spec['nodeUuid'])
    remote=ssh_helper(rem,'status')
    op=spec['operation']; target={k:spec[k] for k in BASE_KEYS}
    if op=='install':
        pre=ssh_helper(rem,'preflight_install',watchdogMinutes=spec['watchdogMinutes'])
        require(pre.get('ok') is True,'; '.join(pre.get('errors') or []) or 'Проверка перед установкой WARP не прошла.')
        _,pid,pname=node_profile_has_warp(panel,row)
        return {'address':row['address'],'ipv4':addr,'profileUuid':pid,'profileName':pname,
                'nodeName':b.label(row.get('name')),'assignment':row.get('configProfile'),
                'oldConfig':None,'newConfig':None,'remote':remote,'preflight':pre},rem
    if op=='uninstall':
        require(remote.get('installed') is True,'WARP Native не установлен на этой ноде.')
        has_route,pid,pname=node_profile_has_warp(panel,row)
        require(not has_route,'Сначала удалите маршрут WARP из профиля Xray перед удалением WARP Native.')
        return {'address':row['address'],'ipv4':addr,'profileUuid':pid,'profileName':pname,
                'nodeName':b.label(row.get('name')),'assignment':row.get('configProfile'),
                'oldConfig':None,'newConfig':None,'remote':remote},rem

    profile,cfg,a,exclusive,inbounds=profile_info(panel,row, True)
    rule=managed_rule(cfg)
    if op in ('service','restart'):
        require(remote.get('manageable') is True and remote.get('guardLoaded') is True and remote.get('guardActive') is True and remote.get('guardEnabled') is True,
                'Установите проверенную версию WARP Native из панели или rr → 6. Непроверенные службы не управляются из панели.')
        require(not (has_warp_outbound(cfg) and (not target['active'] or not target['autostart'])),
                'Сначала отключите Xray-маршрут WARP: остановка туннеля прервёт соединения пользователей.')
        new=cfg
    else:
        require(row.get('isConnected') is True,'Изменение профиля допустимо только для онлайн-ноды.')
        require(target=={k:remote.get(k) for k in BASE_KEYS},'Настройки службы изменились, обновите состояние и повторите.')
        if op in ('route-add','route-update'):
            require(remote.get('manageable') is True and all(remote.get(k) is True for k in ('active','autostart','guardActive','guardEnabled','guardLoaded','interface')),
                    'WARP, автозапуск и kill-switch должны быть активны и проверены.')
            require(ssh_helper(rem,'probe').get('connected') is True,'Cloudflare не подтвердил WARP-соединение.')
        tags=[i['tag'] for i in inbounds if i['uuid'] in spec['inbounds']]
        require(len(tags)==len(spec['inbounds']) and len(set(tags))==len(tags),'Входящие подключения изменились.')
        new=new_config(profile,tags,op,spec['domains'])
        data=base64.b64encode(json.dumps(new,separators=(',',':')).encode()).decode()
        require(len(data)<1000000,'Профиль слишком большой для теста.')
        rem.run(f"set -eu\nprintf '%s' {shlex.quote(data)} | base64 -d | docker exec -i remnanode /usr/local/bin/xray run -test -config stdin: >/dev/null",timeout=30)
        if op in ('route-add','route-update'):
            egress=rem.run('curl -4fsS --interface warp --connect-timeout 5 --max-time 10 https://api.ipify.org')
            require(b.public_ip(egress),'Проверка внешнего IP WARP не прошла.')
            rem.probe(OUTBOUND,egress)
    return {'address':row['address'],'ipv4':addr,'profileUuid':profile['uuid'],'profileName':b.label(profile.get('name')),
            'nodeName':b.label(row.get('name')),'assignment':a,'oldConfig':cfg,'newConfig':new,'remote':remote},rem


def pending(node_uuid):
    result=[]
    for p in sorted(STATE_DIR.glob('operation-*.json')):
        raw=b.read_private(p);require(raw,'Журнал WARP недоступен.')
        v=json.loads(raw);require(isinstance(v,dict) and b.IDENT.fullmatch(str(v.get('id',''))),'Журнал WARP повреждён.')
        if v.get('nodeUuid')==node_uuid and v.get('status') in ('applying','rollback_failed'):
            result.append({'id':v['id'],'stage':v.get('stage','unknown')})
    return result


def recover(panel,path,j):
    snap=j['snapshot']; old=snap['oldConfig']; new=snap['newConfig']; ident=j['nodeUuid']
    op=j['spec']['operation']
    try:
        row,addr,rem=pinned_node(panel,ident)
        require(addr==snap['ipv4'] and row['address']==snap['address'],'Адрес ноды изменился.')
        if op=='install':
            had_account=bool((snap.get('remote') or {}).get('hasAccount'))
            ssh_helper(rem,'cleanup_partial',preserveAccount=had_account)
            j['status']='rolled_back'
            b.write_state(path,j);return True
        if op=='uninstall':
            remote=ssh_helper(rem,'status')
            require(remote.get('fingerprint')==snap['remote']['fingerprint'],'Удаление WARP уже затронуло ноду; восстановите из /var/lib/remnawave-warp-backups вручную.')
            j['status']='rolled_back'
            b.write_state(path,j);return True
        require(b.assignment(row)==snap['assignment'],'Назначение ноды изменилось.')
        b.profile_exclusive(panel,snap['profileUuid'],ident)
        current=panel.profile(snap['profileUuid'])['config']
        if current!=old:
            require(current==new,'Профиль изменён сторонней операцией. Автоматический откат запрещён.')
            panel.request('PATCH','config-profiles',{'uuid':snap['profileUuid'],'config':old})
            require(panel.profile(snap['profileUuid'])['config']==old,'Не удалось восстановить профиль.')
        if op in ('service','restart'):
            remote=ssh_helper(rem,'status'); prev=snap['remote']; target={k:j['spec'][k] for k in BASE_KEYS}
            require(remote.get('staticFingerprint')==prev.get('staticFingerprint') and remote.get('manageable') is True,'Файлы WARP изменились.')
            prev_target={k:prev[k] for k in BASE_KEYS}; cur={k:remote[k] for k in BASE_KEYS}
            if cur!=prev_target:
                # Restore only exact expected target; intermediate/foreign changes
                # are ambiguous and require manual recovery.
                require(cur==target,'Промежуточное состояние WARP требует ручного восстановления.')
                ssh_helper(rem,'apply',expected=remote['fingerprint'],target=prev_target,restart=False)
        j['status']='rolled_back'
    except Exception: j['status']='rollback_failed'
    b.write_state(path,j);return j['status']=='rolled_back'


def apply(panel, spec, snap, rem):
    ident=uuid.uuid4().hex; path=STATE_DIR/('operation-'+ident+'.json')
    j={'id':ident,'nodeUuid':spec['nodeUuid'],'spec':spec,'snapshot':snap,'stage':'backup','status':'applying'}
    b.write_state(path,j)
    extra={}
    try:
        backup=ops_backup_checker.dispatch('backup.create',{})
        require(backup.get('status')=='ok' and backup.get('pgRestoreList') is True,'Не удалось создать проверенную резервную копию.')
        j['backupId']=backup.get('backup',{}).get('id');b.write_state(path,j)
        fresh,rem=snapshot(panel,spec);require(b.digest(fresh)==b.digest(snap),'Нода или настройки изменились после бэкапа.')
        j['stage']='apply';b.write_state(path,j)
        if spec['operation']=='install':
            res=ssh_helper(rem,'install',expected=snap['remote']['fingerprint'],target={k:spec[k] for k in BASE_KEYS})
            require(res.get('manageable') is True and res.get('active') is True and (res.get('probe') or {}).get('connected') is True,
                    'Установка WARP Native не подтвердила активное соединение.')
            extra={'probe':res.get('probe'),'pinned':res.get('pinned')}
        elif spec['operation']=='uninstall':
            res=ssh_helper(rem,'uninstall',expected=snap['remote']['fingerprint'],keepAccount=spec.get('keepAccount',False),backupId=ident)
            require(res.get('installed') is False and res.get('active') is False and res.get('guardLoaded') is False,
                    'Удаление WARP Native не подтвердило чистое состояние ноды.')
            extra={'nodeBackupPath':res.get('backupPath'),'accountKept':bool(res.get('accountKept'))}
            if isinstance(res.get('packages'),dict):extra['packages']=res['packages']
            if isinstance(res.get('wgSliceStopped'),bool):extra['wgSliceStopped']=res['wgSliceStopped']
        elif spec['operation'] in ('service','restart'):
            ssh_helper(rem,'apply',expected=snap['remote']['fingerprint'],target={k:spec[k] for k in BASE_KEYS},restart=spec['operation']=='restart')
        else:
            b.profile_exclusive(panel,snap['profileUuid'],spec['nodeUuid'])
            require(panel.profile(snap['profileUuid'])['config']==snap['oldConfig'],'Профиль изменился.')
            panel.request('PATCH','config-profiles',{'uuid':snap['profileUuid'],'config':snap['newConfig']})
            require(panel.profile(snap['profileUuid'])['config']==snap['newConfig'],'Панель не подтвердила конфигурацию.')
            def verify_node():
                require(panel.node(spec['nodeUuid']).get('isConnected') is True,'Нода не подтвердила онлайн после изменения.')
                if spec['operation'] in ('route-add','route-update'):
                    require(ssh_helper(rem,'probe').get('connected') is True,'Не удалось повторно подтвердить WARP.')
            b.wait_probe(verify_node,'Нода не подтвердила работу после изменения профиля.')

        j['status']='ok';j['stage']='complete';b.write_state(path,j)
        # Keep audit metadata, not copies of successful private profile configs.
        path.unlink()
        return {'status':'ok','operationId':ident,'backupId':j['backupId'],**extra}
    except Exception as e:
        if j['stage']=='backup':
            path.unlink(missing_ok=True);rollback='not_needed'
        else:
            rollback='complete' if recover(panel,path,j) else 'manual_required'
        return {'status':'error','message':str(e) if isinstance(e,b.BridgeError) else 'Операция WARP не подтверждена.',
                'operationId':ident,'rollback':rollback}


def dispatch(action,payload):
    if action not in SUPPORTED or not isinstance(payload,dict):raise ValueError('Invalid WARP action')
    STATE_DIR.mkdir(parents=True,mode=0o700,exist_ok=True)
    try:
        panel=b.Panel()
        if action in ('warp.status','warp.check'):
            if set(payload)!={'nodeUuid'}:raise ValueError('Invalid node')
            return catalog(panel,b.uid(payload['nodeUuid']),action=='warp.check')
        if action=='warp.recover':
            if set(payload)!={'operationId'} or not isinstance(payload['operationId'],str) or not b.IDENT.fullmatch(payload['operationId']):raise ValueError('Invalid operation')
            path=STATE_DIR/('operation-'+payload['operationId']+'.json');raw=b.read_private(path);require(raw,'Журнал не найден.')
            j=json.loads(raw);require(j['id']==payload['operationId'] and j['status'] in ('applying','rollback_failed'),'Нет незавершённой операции.')
            return {'status':'ok' if recover(panel,path,j) else 'error','operationId':j['id'],'rollback':j['status']}
        if action=='warp.plan':
            spec=parse(payload);require(not pending(spec['nodeUuid']),'Сначала восстановите незавершённую операцию WARP.')
            snap,_=snapshot(panel,spec);ident=uuid.uuid4().hex
            for p in STATE_DIR.glob('plan-*.json'):
                if p.stat().st_mtime<time.time()-2*TTL:p.unlink(missing_ok=True)
            b.write_state(STATE_DIR/('plan-'+ident+'.json'),{'id':ident,'created':time.time(),'digest':b.digest(snap),'spec':spec})
            out={'status':'ok','planId':ident,'expiresIn':TTL,'node':snap['nodeName'],'profile':snap['profileName'],'operation':spec['operation'],
                 'domains':spec['domains'],'inboundCount':len(spec['inbounds']),'target':{k:spec[k] for k in BASE_KEYS},'keepAccount':spec.get('keepAccount',False)}
            if spec['operation']=='install' and snap.get('preflight'):
                pre=snap['preflight']
                out['preflight']={'arch':pre.get('arch'),'freeMb':pre.get('freeMb'),'hasExistingAccount':pre.get('hasExistingAccount'),
                                  'wgInstalled':pre.get('wgInstalled'),'nftInstalled':pre.get('nftInstalled'),'pinned':pre.get('pinned')}
            return out
        if set(payload)!={'planId'} or not isinstance(payload['planId'],str) or not b.IDENT.fullmatch(payload['planId']):raise ValueError('Invalid plan')
        path=STATE_DIR/('plan-'+payload['planId']+'.json');raw=b.read_private(path);require(raw,'План отсутствует.')
        plan=json.loads(raw);path.unlink();require(plan['id']==payload['planId'] and 0<=time.time()-plan['created']<=TTL,'План устарел.')
        spec=parse(plan['spec']);require(not pending(spec['nodeUuid']),'Незавершённая операция WARP.')
        snap,rem=snapshot(panel,spec);require(b.digest(snap)==plan['digest'],'Состояние изменилось. Повторите проверку.')
        return apply(panel,spec,snap,rem)
    except b.BridgeError as e:return {'status':'error','message':str(e),'rollback':'not_needed'}
