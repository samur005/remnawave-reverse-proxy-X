"""Planned, single-lineage certificate operations. No arbitrary commands, paths,
credentials or ACME endpoints may come from the panel. Never stop ingress for
an HTTP challenge; existing DNS-01 and webroot templates, or free TCP/80, only.
"""
from __future__ import annotations
import base64
import contextlib
import datetime as dt
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import stat
import subprocess
import tempfile
import time
import uuid
import ops_bridge as b
import ops_components as components

ACTIONS=frozenset({'certificates.catalog','certificates.plan','certificates.apply','certificates.recover'})
# Real ACME qualification exercises Certbot HTTP-01 standalone/webroot,
# separate staging and production-like CAs, and directory-mounted Nginx
# reload/rollback. DNS-01 plugins, wildcard and file-bound restart are not
# released. Registered dispatch enforces the qualified subset on every plan,
# apply and recovery; experimental dispatch remains available to test guards.
QUALIFIED_METHODS=frozenset({'standalone','webroot'})
SUPPORTED=ACTIONS
STATE_DIR=Path('/var/lib/remnawave-maintenance/certificates')
LE_ROOT=Path('/etc/letsencrypt')
PROD='https://acme-v02.api.letsencrypt.org/directory'
STAGING='https://acme-staging-v02.api.letsencrypt.org/directory'
ID=re.compile(r'[a-f0-9]{32}\Z')
NAME=re.compile(r'[a-z0-9][a-z0-9.-]{0,252}\Z')
PEMS=('cert','chain','fullchain','privkey')
DNS_METHODS={'dns-cloudflare':('dns_cloudflare_credentials','--dns-cloudflare-credentials'), 'dns-gcore':('dns_gcore_credentials','--dns-gcore-credentials'), 'dns-bunny':('dns_bunny_credentials','--dns-bunny-credentials')}
HOOK_KEYS={'pre_hook','post_hook','renew_hook','deploy_hook'}
HOOK_RE=re.compile(r'^\s*(pre_hook|post_hook|renew_hook|deploy_hook|no_directory_hooks|run_deploy_hooks)\s*=')
# Only exact, existing hooks from the installer or inert hooks may be preserved.
# Never execute these during the wizard: Certbot CLI overrides them explicitly.
OWNED_HOOKS={
 '/bin/true','true','/usr/bin/true',
 '/usr/bin/docker restart remnawave-nginx','docker restart remnawave-nginx',
 'docker restart remnawave-nginx >/dev/null 2>&1 || true',
 'docker restart remnawave-nginx remnawave-caddy 2>/dev/null || true',
 "/usr/bin/docker stop remnawave-nginx; if [ -x /usr/sbin/ufw ] && ! /usr/sbin/ufw status | grep -Eq '^80(/tcp)?[[:space:]]+ALLOW( IN)?[[:space:]]+Anywhere'; then /usr/sbin/ufw allow 80/tcp comment 'HTTP for ACME challenge' >/dev/null && touch /run/remnawave-acme-port80; fi",
 '/usr/bin/docker start remnawave-nginx; if [ -f /run/remnawave-acme-port80 ]; then /usr/sbin/ufw delete allow 80/tcp >/dev/null; rm -f /run/remnawave-acme-port80; fi',
}
require=b.require
Error=b.BridgeError


def fqdn(value):
    require(isinstance(value,str) and value==value.strip().lower() and len(value)<=253 and b.fqdn(value)==value,"Укажите публичное DNS-имя в нижнем регистре (без URL, порта или IP).")
    return value


def cert_name(value):
    require(isinstance(value,str) and NAME.fullmatch(value) and '..' not in value and value[-1].isalnum(),"Некорректное имя сертификата.")
    return value


def san(value):
    if value.startswith('*.'):return '*.'+fqdn(value[2:])
    return fqdn(value)


def validate_spec(payload):
    if not isinstance(payload,dict):raise ValueError('Invalid certificate plan')
    kind=payload.get('kind')
    if kind=='issue':
        if set(payload)!={'kind','domain','source','wildcard'} or type(payload['wildcard']) is not bool:raise ValueError('Invalid issue plan')
        domain=fqdn(payload['domain']); source=payload['source']
        if source!='standalone':cert_name(source)
        require(not payload['wildcard'] or source!='standalone',"Wildcard требует DNS-01.")
        return {'kind':kind,'domain':domain,'source':source,'wildcard':payload['wildcard']}
    if kind=='renew':
        if set(payload)!={'kind','name','force'} or type(payload['force']) is not bool:raise ValueError('Invalid renewal plan')
        return {'kind':kind,'name':cert_name(payload['name']),'force':payload['force']}
    raise ValueError('Invalid certificate operation')


def private_directory(path):
    path.mkdir(mode=0o700,parents=True,exist_ok=True)
    s=path.lstat();require(stat.S_ISDIR(s.st_mode) and s.st_uid==os.geteuid() and not(s.st_mode&0o077),"Небезопасный каталог журнала сертификатов.")


def owned_file(path,secret=False,limit=1024*1024):
    path=Path(path)
    try:
        require(path.resolve(strict=True)==path,"Недопустимая ссылка в конфигурации сертификата.")
        s=path.lstat();require(stat.S_ISREG(s.st_mode) and s.st_uid==os.geteuid() and not(s.st_mode&(0o077 if secret else 0o022)) and 0<s.st_size<=limit,"Недопустимый файл сертификата или credentials.")
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
        with os.fdopen(fd,'rb') as f:
            fs=os.fstat(f.fileno());require((fs.st_dev,fs.st_ino)==(s.st_dev,s.st_ino),"Файл изменился.");data=f.read(limit+1)
        require(len(data)<=limit,"Файл слишком большой.");return data
    except (OSError,RuntimeError):raise Error('Не удалось безопасно прочитать файл сертификата.') from None


def safe_root_path(raw,roots,secret=False,directory=False):
    require(isinstance(raw,str) and raw.startswith('/') and '\\' not in raw and not any(ord(ch)<32 for ch in raw),"Некорректный сохранённый путь.")
    p=Path(raw)
    try:
        require(p.resolve(strict=True)==p and any(p.is_relative_to(r) for r in roots),"Путь не входит в разрешённую область.")
        for parent in (p,*p.parents):
            info=parent.lstat(); require(info.st_uid==os.geteuid() and not(info.st_mode&0o022) and (parent==p or stat.S_ISDIR(info.st_mode)),"Небезопасный путь сертификата.")
        if directory:require(p.is_dir(),"Webroot отсутствует.")
        else:owned_file(p,secret=secret)
        return p
    except (OSError,RuntimeError):raise Error('Сохранённый путь недоступен.') from None


def renewal_parameters(path,root,credential_roots,webroot_roots):
    raw=owned_file(path,limit=65536).decode('utf-8','strict'); values={}; hooks=[]; maps={}; section='root'
    for line in raw.splitlines():
        clean=line.strip()
        if not clean or clean.startswith('#'):continue
        if clean=='[renewalparams]':section='renewal';continue
        if clean=='[[webroot_map]]':section='webroot_map';continue
        if clean.startswith('['):raise Error('Неподдерживаемая секция renewal-конфига.')
        if '=' not in clean:raise Error('Некорректный renewal-конфиг.')
        k,v=(part.strip() for part in clean.split('=',1))
        if section=='webroot_map':maps[fqdn(k)]=v;continue
        require(k not in values,"Дублирующийся параметр renewal-конфига.");values[k]=v
        if k in HOOK_KEYS:
            require(v in OWNED_HOOKS,"У сертификата нестандартный hook: веб-операция отключена.");hooks.append(line)
        elif k in ('no_directory_hooks','run_deploy_hooks'):
            require(v.lower() in ('true','false'),"Некорректная настройка hook.");hooks.append(line)
        # Certbot persists explicit --config-dir/--work-dir/--logs-dir and
        # --http-01-port even when equal to its defaults (renewal.CONFIG_ITEMS).
        # Accept only the exact directories and standard port the wizard uses.
        # Custom bind addresses, ports, hooks and ACME parameters stay fail-closed.
        canonical={'config_dir':str(root),'work_dir':'/var/lib/letsencrypt','logs_dir':'/var/log/letsencrypt','http01_port':'80'}
        if k in canonical:
            require(v==canonical[k],"Нестандартный путь или порт ACME: требуется штатный CLI.")
        else:
            require(k not in {'manual_auth_hook','manual_cleanup_hook','eab_hmac_key','eab_kid','http01_address','tls_sni_01_port'},"У сертификата нестандартный параметр ACME.")
    expected={'archive_dir':str(root/'archive'/path.stem),**{item:str(root/'live'/path.stem/(item+'.pem')) for item in PEMS}}
    require(all(values.get(k)==v for k,v in expected.items()),"Renewal-конфиг указывает на другой или нестандартный lineage.")
    require(values.get('server',PROD)==PROD,"Поддерживается только штатный Let's Encrypt production.")
    require(values.get('installer','None') in ('None','none',''),"У сертификата есть самостоятельный installer; требуется CLI.")
    method=values.get('authenticator')
    require(method in ('standalone','webroot',*DNS_METHODS),"Метод сертификата не поддерживается веб-мастером.")
    config={'method':method,'hooks':hooks,'digest':hashlib.sha256(raw.encode()).hexdigest()}
    if method in DNS_METHODS:
        key,flag=DNS_METHODS[method];p=safe_root_path(values.get(key,values.get(key.replace('_','-'))),credential_roots,secret=True)
        # Bind plan to file bytes without exposing data; plan stored root-only.
        config.update(credential=str(p),credentialDigest=hashlib.sha256(owned_file(p,secret=True)).hexdigest())
    if method=='webroot':
        paths=set(maps.values());rootval=values.get('webroot_path','').rstrip(',').strip()
        if rootval:paths.add(rootval)
        require(len(paths)==1,"Поддерживается один общий webroot.")
        config['webroot']=str(safe_root_path(next(iter(paths)),webroot_roots,directory=True))
    return config


def atomic_bytes(path,data,mode=0o600):
    tmp=path.parent/('.rwx-cert-'+uuid.uuid4().hex)
    try:
        with os.fdopen(os.open(tmp,os.O_CREAT|os.O_EXCL|os.O_WRONLY,mode),'wb') as f:f.write(data);f.flush();os.fsync(f.fileno())
        os.replace(tmp,path);fd=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY)
        try:os.fsync(fd)
        finally:os.close(fd)
    finally:tmp.unlink(missing_ok=True)


def restore_hooks(conf,original):
    text=owned_file(conf,limit=65536).decode('utf-8','strict');lines=[l for l in text.splitlines() if not HOOK_RE.match(l)]
    # Hooks belong inside renewalparams, before optional nested webroot map.
    if original:
        require('[renewalparams]' in lines,"Не найдена секция renewalparams.")
        i=lines.index('[renewalparams]')+1;lines[i:i]=original
    atomic_bytes(conf,('\n'.join(lines)+'\n').encode())


class Host:
    def __init__(self,root=LE_ROOT):
        self.root=Path(root);self.credential_roots=(Path('/root/.secrets/certbot'),self.root);self.webroot_roots=(Path('/var/www'),Path('/srv/www'),Path('/opt/remnawave'))
    def run(self,args,timeout=20,input=None):
        try:
            r=subprocess.run(args,input=input,stdin=subprocess.DEVNULL if input is None else None,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=timeout,check=False,env={'PATH':'/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin','HOME':'/root','LC_ALL':'C','TZ':'UTC'})
            require(r.returncode==0 and len(r.stdout)<=2*1024*1024,"Команда проверки или ACME не завершилась успешно.")
            return r.stdout
        except (OSError,subprocess.TimeoutExpired):raise Error('Команда проверки или ACME недоступна/истёк тайм-аут.') from None
    @contextlib.contextmanager
    def certbot_lock(self):
        # Certbot uses POSIX record locking on config-dir/.certbot.lock. This
        # serializes our short backup/install/rollback sections with certbot.
        fd=os.open(self.root/'.certbot.lock',os.O_CREAT|os.O_NOFOLLOW|os.O_RDWR,0o600)
        try:
            info=os.fstat(fd);require(stat.S_ISREG(info.st_mode) and info.st_uid==os.geteuid() and not(info.st_mode&0o022) and info.st_nlink==1,"Небезопасный lock Certbot.")
            try:fcntl.lockf(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            except OSError:raise Error('Другая операция Certbot уже выполняется.') from None
            current=(self.root/'.certbot.lock').lstat();require((info.st_dev,info.st_ino)==(current.st_dev,current.st_ino),"Lock Certbot изменился.")
            yield
        finally:os.close(fd)
    def executable(self):
        for config in (self.root/'cli.ini',Path('/root/.config/letsencrypt/cli.ini')):
            if os.path.lexists(config):
                info=config.lstat();require(stat.S_ISREG(info.st_mode) and info.st_uid==os.geteuid() and not(info.st_mode&0o022),"Небезопасный глобальный cli.ini.")
                raw=owned_file(config,limit=65536).decode('utf-8','strict') if info.st_size else ''
                require(not any(line.strip() and not line.lstrip().startswith('#') for line in raw.splitlines()),"Нестандартный глобальный cli.ini: используйте штатный rr.")
        for p in (Path('/usr/bin/certbot'),Path('/snap/bin/certbot')):
            if p.exists() and os.access(p,os.X_OK):return str(p)
        raise Error('Certbot не установлен; сначала установите его штатным rr.')
    def config(self,name):return self.root/'renewal'/(name+'.conf')
    def lineage(self,name):
        name=cert_name(name);l=self.root/'live'/name;a=self.root/'archive'/name
        require(l.is_dir() and a.is_dir() and l.resolve()==l and a.resolve()==a,"Certbot lineage недоступен или нестандартен.")
        links={};hashes={};versions=set()
        for item in PEMS:
            f=l/(item+'.pem');require(f.is_symlink(),"Нестандартная структура Certbot live.")
            dest=f.resolve(strict=True);m=re.fullmatch(item+r'([0-9]+)\.pem',dest.name)
            require(dest.parent==a and m,"Некорректная ссылка Certbot.");versions.add(m.group(1));links[item]=os.readlink(f)
            hashes[item]=hashlib.sha256(owned_file(dest,secret=item=='privkey')).hexdigest()
        require(len(versions)==1,"Версии live сертификатов не совпадают.")
        cert=l/'cert.pem';key=l/'privkey.pem'
        raw=self.run(['openssl','x509','-in',str(cert),'-noout','-ext','subjectAltName']).decode()
        domains=sorted(set(san(v.lower()) for v in re.findall(r'DNS:([^,\s]+)',raw)))
        require(domains and len(domains)<=100,"Не найдены SAN DNS имена сертификата.")
        expires=self.run(['openssl','x509','-in',str(cert),'-noout','-enddate']).decode().strip()
        expiration=dt.datetime.strptime(expires.removeprefix('notAfter='),'%b %d %H:%M:%S %Y GMT').replace(tzinfo=dt.timezone.utc)
        require(self.run(['openssl','x509','-in',str(cert),'-pubkey','-noout'])==self.run(['openssl','pkey','-in',str(key),'-pubout']),"Ключ и сертификат не совпадают.")
        full=l/'fullchain.pem'
        require(self.run(['openssl','x509','-in',str(cert),'-noout','-fingerprint','-sha256'])==self.run(['openssl','x509','-in',str(full),'-noout','-fingerprint','-sha256']),"Первый сертификат fullchain не совпадает.")
        return {'name':name,'domains':domains,'expiresAt':expiration.isoformat(),'links':links,'hashes':hashes}
    def method(self,name):return renewal_parameters(self.config(name),self.root,self.credential_roots,self.webroot_roots)
    def catalog(self):
        rows=[];sources=[]
        for p in sorted((self.root/'renewal').glob('*.conf'))[:128]:
            name=p.stem
            try:
                info=self.lineage(name);method=self.method(name)
                rows.append({'name':name,'domains':info['domains'],'method':method['method'],'eligible':True})
                if method['method']!='standalone':sources.append({'name':name,'method':method['method'],'domains':info['domains']})
            except (Error,OSError,ValueError,UnicodeError):
                if NAME.fullmatch(name):rows.append({'name':name,'eligible':False,'reason':'Неподдерживаемый lineage или конфигурация.'})
        return {'status':'ok','lineages':rows,'sources':sources}
    def http_dns(self,domains):
        local=json.loads(self.run(['ip','-j','address','show']))
        public={a['local'] for iface in local for a in iface.get('addr_info',[]) if 'local' in a and ipaddress.ip_address(a['local']).is_global}
        try:
            public.add(self.run(['curl','-4fsS','--connect-timeout','4','--max-time','8','https://api.ipify.org']).decode().strip())
        except Error:pass
        answers={}
        for domain in domains:
            require(not domain.startswith('*.'),"HTTP-01 не поддерживает wildcard.")
            try:ips={a[4][0] for a in socket.getaddrinfo(domain,80,type=socket.SOCK_STREAM)}
            except OSError:raise Error('DNS имя не разрешается.') from None
            require(ips and all(ipaddress.ip_address(i).is_global and i in public for i in ips),"A/AAAA домена должны указывать на этот сервер.")
            answers[domain]=sorted(ips)
        return answers
    def http_port(self,method):
        if method=='standalone':require(not self.run(['ss','-H','-ltn','sport','=',':80']).strip(),"Порт TCP/80 занят. Мастер не останавливает ingress для ACME; выберите DNS-01/webroot или штатный rr.")
    def ingress(self,name):
        # Read only Docker-managed bind mounts, never return config, environment or private keys.
        ids=self.run(['docker','ps','--no-trunc','-q']).decode().splitlines();consumers=[]
        if not ids:return consumers
        require(len(ids)<=128 and all(re.fullmatch(r'[a-f0-9]{64}',i) for i in ids),"Невозможно безопасно проверить ingress.")
        fmt='{{json .Id}}\t{{json .Name}}\t{{json .Mounts}}'
        output=self.run(['docker','inspect','--type','container','--format',fmt,*ids]).decode()
        live=self.root/'live'/name;archive=self.root/'archive'/name
        for line in output.splitlines():
            ident,label,mounts=map(json.loads,line.split('\t'));matches=[];file_bound=False
            for m in mounts:
                if m.get('Type')!='bind':continue
                src=Path(m.get('Source',''));dst=Path(m.get('Destination',''))
                if not src.is_absolute() or not dst.is_absolute() or '..' in dst.parts:continue
                target=live/'fullchain.pem'
                if target.is_relative_to(src):
                    matches.append(str(dst/target.relative_to(src)));file_bound|=src==target
                elif src.is_relative_to(archive):raise Error('Ingress использует файл archive напрямую; автоматическое обновление невозможно.')
                elif src.is_relative_to(live) and src.name=='privkey.pem':file_bound=True
            if not matches:continue
            require(label=='/remnawave-nginx' and re.fullmatch(r'[a-f0-9]{64}',ident),"Сертификат используется нестандартным ingress; требуется ручное обновление.")
            require(len(set(matches))==1,"Неоднозначный mount сертификата nginx.")
            self.run(['docker','exec',ident,'nginx','-t'])
            consumers.append({'id':ident,'path':matches[0],'restart':file_bound})
        return consumers
    def verify_fresh(self,name):
        l=self.root/'live'/name
        self.run(['openssl','verify','-untrusted',str(l/'chain.pem'),str(l/'cert.pem')])
    def activate(self,consumers,expected,recovery=False):
        for c in consumers:
            ident=c['id'];require(re.fullmatch(r'[a-f0-9]{64}',ident),"Некорректный ingress.")
            if not (recovery and c['restart']):self.run(['docker','exec',ident,'nginx','-t'])
            if c['restart']:self.run(['docker','restart',ident],60)
            else:self.run(['docker','exec',ident,'nginx','-s','reload'])
            self.run(['docker','exec',ident,'nginx','-t'])
            mounted=self.run(['docker','exec',ident,'cat',c['path']])
            require(hashlib.sha256(mounted).hexdigest()==expected['hashes']['fullchain'],"Ingress не подтвердил новый сертификат.")
    def absent(self,name):return not any(os.path.lexists(p) for p in (self.root/'live'/name,self.root/'archive'/name,self.config(name)))
    def certbot(self,name,domains,method,stage,work,force=True):
        args=[self.executable(),'certonly','--config','/dev/null','--non-interactive','--agree-tos','--register-unsafely-without-email','--no-directory-hooks','--pre-hook','/bin/true','--post-hook','/bin/true','--deploy-hook','/bin/true','--cert-name',name,'--server',STAGING if stage else PROD]
        if stage:args+=['--dry-run','--config-dir',str(work/'config'),'--work-dir',str(work/'work'),'--logs-dir',str(work/'logs')]
        else:
            args+=['--config-dir',str(self.root),'--work-dir','/var/lib/letsencrypt','--logs-dir','/var/log/letsencrypt']
            args+=['--force-renewal'] if force else ['--keep-until-expiring']
        auth=method['method']
        if auth in DNS_METHODS:
            seconds={'dns-cloudflare':'60','dns-gcore':'80','dns-bunny':'120'}[auth]
            args+=['--authenticator',auth,DNS_METHODS[auth][1],method['credential'],'--'+auth+'-propagation-seconds',seconds]
        elif auth=='webroot':args+=['--webroot','--webroot-path',method['webroot']]
        else:args+=['--standalone','--http-01-port','80']
        args+=['--preferred-challenges','dns-01' if auth in DNS_METHODS else 'http-01']
        for domain in domains:args+=['-d',domain]
        self.run(args,timeout=240)


def domain_authorized(domain,source_domains):
    return any(domain==s.removeprefix('*.') or domain.endswith('.'+s.removeprefix('*.')) for s in source_domains)


def snapshot(host,spec):
    host.executable();name=spec['name'] if spec['kind']=='renew' else spec['domain']
    if spec['kind']=='renew':
        old=host.lineage(name);method=host.method(name);domains=old['domains'];consumers=host.ingress(name)
    else:
        require(host.absent(name),"Сертификат с таким именем уже существует; используйте продление.")
        old=None;consumers=[];domains=[name]+(['*.'+name] if spec['wildcard'] else [])
        if spec['source']=='standalone':method={'method':'standalone','hooks':[]}
        else:
            source=host.lineage(spec['source']);method=host.method(spec['source'])
            require(method['method']!='standalone',"Этот источник не является сохранённым DNS/webroot.")
            if method['method'] in DNS_METHODS:require(domain_authorized(name,source['domains']),"DNS-имя вне области выбранного сохранённого сертификата.")
            method={**method,'hooks':[]}
        require(not spec['wildcard'] or method['method'] in DNS_METHODS,"Wildcard требует DNS-01.")
    auth=method['method'];dns={}
    if auth not in DNS_METHODS:dns=host.http_dns(domains);host.http_port(auth)
    return {'name':name,'domains':domains,'method':method,'old':old,'consumers':consumers,'dns':dns}


def public_plan(snap,ident):
    restart=any(c['restart'] for c in snap['consumers'])
    return {'status':'ok','planId':ident,'expiresIn':300,'name':snap['name'],'domains':snap['domains'],'method':snap['method']['method'],'restartRequired':restart,'reloadRequired':bool(snap['consumers']) and not restart,'expiresAt':(snap['old'] or {}).get('expiresAt'),'message':'Проверка staging перед выпуском; резервная копия lineage; существующие конфиги nginx не меняются.'}


def backup(host,snap,job):
    if not snap['old']:return
    d=job/'backup';private_directory(d)
    for item in PEMS:
        f=host.root/'live'/snap['name']/(item+'.pem');atomic_bytes(d/(item+'.pem'),owned_file(f.resolve(strict=True),secret=item=='privkey'))
    atomic_bytes(d/'renewal.conf',owned_file(host.config(snap['name']),limit=65536))


def rollback(host,data,job):
    snap=data['snapshot'];old=snap['old'];name=snap['name']
    if data['stage'] in ('backup','staging'):return True
    if not old:return host.absent(name) # Do not silently delete a newly issued lineage or account.
    try:
        with host.certbot_lock():
            current=host.lineage(name)
            # Only undo the exact version written by this operation; preserve unrelated renewal.
            require((current['hashes']==old['hashes'] and current['links']==old['links']) or (current['hashes']==data.get('newHashes') and current['links']==data.get('newLinks')),"Сертификат изменён другой операцией.")
            config_hash=hashlib.sha256(owned_file(host.config(name),limit=65536)).hexdigest()
            require(config_hash in (snap['method']['digest'],data.get('newConfigHash')),"Renewal-конфиг изменён другой операцией.")
            for item,target in old['links'].items():
                link=host.root/'live'/name/(item+'.pem');dest=(link.parent/target).resolve(strict=True)
                require(hashlib.sha256(owned_file(dest,secret=item=='privkey')).hexdigest()==old['hashes'][item],"Резервная версия архива изменилась.")
                tmp=link.parent/('.rwx-cert-'+uuid.uuid4().hex);os.symlink(target,tmp);os.replace(tmp,link)
            atomic_bytes(host.config(name),owned_file(job/'backup'/'renewal.conf',limit=65536))
            if snap['consumers'] and (current['hashes']!=old['hashes'] or data.get('stage')=='activation'):host.activate(snap['consumers'],old,recovery=True)
            require(host.lineage(name)['hashes']==old['hashes'],"Не подтверждён откат сертификата.")
            return True
    except (Error,OSError,ValueError):return False


def apply(host,spec,snap,job,ident):
    data={'id':ident,'status':'applying','snapshot':snap,'stage':'backup'};journal=job/'operation.json';b.write_state(journal,data)
    try:
        if snap['old']:
            with host.certbot_lock():
                require(b.digest(snapshot(host,spec))==b.digest(snap),"Параметры изменились перед резервной копией.")
                backup(host,snap,job)
        data['stage']='staging';b.write_state(journal,data)
        with tempfile.TemporaryDirectory(prefix='staging-',dir=job) as tmp:host.certbot(snap['name'],snap['domains'],snap['method'],True,Path(tmp))
        require(b.digest(snapshot(host,spec))==b.digest(snap),"Состояние изменилось после проверки staging.")
        data['stage']='production';b.write_state(journal,data)
        host.certbot(snap['name'],snap['domains'],snap['method'],False,job,force=spec.get('force',False))
        with host.certbot_lock():
            fresh=host.lineage(snap['name']);data.update(newHashes=fresh['hashes'],newLinks=fresh['links'],newConfigHash=hashlib.sha256(owned_file(host.config(snap['name']),limit=65536)).hexdigest());b.write_state(journal,data)
            host.verify_fresh(snap['name'])
            require(fresh['domains']==sorted(snap['domains']),"Состав SAN не совпадает с планом.")
            exp=dt.datetime.fromisoformat(fresh['expiresAt']);require(exp>dt.datetime.now(dt.timezone.utc),"Сертификат просрочен.")
            changed=not snap['old'] or fresh['hashes']!=snap['old']['hashes']
            if changed and snap['old']:require(exp>dt.datetime.fromisoformat(snap['old']['expiresAt']),"Срок действия не увеличился.")
            restore_hooks(host.config(snap['name']),snap['method']['hooks'])
            data['newConfigHash']=hashlib.sha256(owned_file(host.config(snap['name']),limit=65536)).hexdigest()
            data['stage']='activation';b.write_state(journal,data)
            if changed and snap['consumers']:host.activate(snap['consumers'],fresh)
            data.update(status='ok',stage='complete');b.write_state(journal,data)
        return {'status':'ok','operationId':ident,'name':fresh['name'],'domains':fresh['domains'],'expiresAt':fresh['expiresAt'],'changed':changed,'stagingVerified':True,'ingressActivated':bool(changed and snap['consumers']),'message':'Сертификат обновлён/выпущен.' if changed else 'Сертификат ещё не требует продления.'}
    except (Error,OSError,ValueError,UnicodeError) as exc:
        # No production modifications if staging or backup failed. After an uncertain
        # issuance/renewal, keep the journal; do not overwrite another process's cert.
        if data['stage'] in ('backup','staging'):rolled=True
        else:
            if snap['old'] and not data.get('newHashes'):
                try:
                    current=host.lineage(snap['name']);
                    if current['hashes']==snap['old']['hashes'] and current['links']==snap['old']['links']:data.update(newHashes=current['hashes'],newLinks=current['links'])
                except Exception:pass
            rolled=rollback(host,data,job)
        data.update(status='rolled_back' if rolled else 'rollback_failed');b.write_state(journal,data)
        return {'status':'error','operationId':ident,'stage':data['stage'],'rollback':'complete' if rolled else 'manual_required','message':str(exc) if isinstance(exc,Error) else 'Операция сертификата не подтверждена.'}


def require_qualified_snapshot(snap):
    require(isinstance(snap,dict) and isinstance(snap.get('method'),dict) and snap['method'].get('method') in QUALIFIED_METHODS,
            "DNS-01/Wildcard пока доступны только через штатный CLI.")
    domains=snap.get('domains')
    require(isinstance(domains,list) and bool(domains) and all(isinstance(v,str) and not v.startswith('*.') for v in domains),
            "Wildcard пока доступны только через штатный CLI.")
    consumers=snap.get('consumers')
    require(isinstance(consumers,list) and all(isinstance(v,dict) and v.get('restart') is False for v in consumers),
            "Прямой mount файла сертификата требует перезапуска ingress; используйте штатный CLI.")


def qualified_catalog(value):
    rows=[]
    for row in value['lineages']:
        if row.get('eligible') and row.get('method') not in QUALIFIED_METHODS:
            rows.append({**row,'eligible':False,'reason':'DNS-01 пока доступен только через штатный CLI.'})
        else:rows.append(row)
    return {**value,'lineages':rows,'sources':[source for source in value['sources'] if source.get('method') in QUALIFIED_METHODS]}


def dispatch_registered(action,payload):
    if action not in SUPPORTED:raise ValueError('Certificate wizard action is not released')
    return dispatch(action,payload,experimental=True,qualified_only=True)


def dispatch(action,payload,*,directory=STATE_DIR,host_factory=Host,experimental=False,qualified_only=False):
    if not experimental or action not in ACTIONS or not isinstance(payload,dict):raise ValueError('Invalid certificate wizard request')
    directory=Path(directory);private_directory(directory);fd=os.open(directory/'.lock',os.O_CREAT|os.O_NOFOLLOW|os.O_RDWR,0o600)
    try:
        fcntl.flock(fd,fcntl.LOCK_EX);host=host_factory();jobs=[]
        for d in directory.glob('job-*'):
            if not ID.fullmatch(d.name[4:]):continue
            raw=b.read_private(d/'operation.json');require(raw,"Не удалось прочитать журнал сертификата.");record=json.loads(raw);require(record.get('id')==d.name[4:],"Некорректный журнал сертификата.")
            if record.get('status') in ('applying','rollback_failed'):jobs.append({'operationId':record['id'],'stage':record['stage'],'status':record['status'],'name':record['snapshot']['name']})
        if action=='certificates.catalog':
            if payload:raise ValueError('Invalid catalog payload')
            catalog=host.catalog()
            if qualified_only:catalog=qualified_catalog(catalog)
            return {**catalog,'pendingOperations':jobs}
        if action=='certificates.recover':
            if set(payload)!={'operationId'} or not isinstance(payload['operationId'],str) or not ID.fullmatch(payload['operationId']):raise ValueError('Invalid recovery ID')
            ident=payload['operationId'];require(any(j['operationId']==ident for j in jobs),"Нет незавершённой операции.");job=directory/('job-'+ident);record=json.loads(b.read_private(job/'operation.json'))
            if qualified_only:require_qualified_snapshot(record['snapshot'])
            rolled=rollback(host,record,job);record['status']='rolled_back' if rolled else 'rollback_failed';b.write_state(job/'operation.json',record)
            return {'status':'ok' if rolled else 'error','operationId':ident,'rollback':record['status']}
        require(not jobs,"Сначала восстановите незавершённую операцию сертификата.")
        if action=='certificates.plan':
            spec=validate_spec(payload);snap=snapshot(host,spec)
            if qualified_only:require_qualified_snapshot(snap)
            ident=uuid.uuid4().hex
            for p in directory.glob('plan-*.json'):
                if p.stat().st_mtime<time.time()-600:p.unlink(missing_ok=True)
            b.write_state(directory/('plan-'+ident+'.json'),{'id':ident,'spec':spec,'digest':b.digest(snap),'createdAt':time.time()});return public_plan(snap,ident)
        if set(payload)!={'planId'} or not isinstance(payload['planId'],str) or not ID.fullmatch(payload['planId']):raise ValueError('Invalid apply ID')
        ident=payload['planId'];path=directory/('plan-'+ident+'.json');raw=b.read_private(path);require(raw,"Сначала выполните проверку.");plan=json.loads(raw);path.unlink()
        require(plan['id']==ident and 0<=time.time()-plan['createdAt']<=300,"Срок проверки истёк.")
        spec=validate_spec(plan['spec']);snap=snapshot(host,spec)
        if qualified_only:require_qualified_snapshot(snap)
        require(b.digest(snap)==plan['digest'],"Параметры изменились; повторите проверку.")
        job=directory/('job-'+ident);job.mkdir(mode=0o700);return apply(host,spec,snap,job,ident)
    except (Error,OSError,ValueError,UnicodeError) as exc:return {'status':'error','message':str(exc) if isinstance(exc,Error) else 'Некорректная операция сертификата.','rollback':'not_needed'}
    finally:os.close(fd)
