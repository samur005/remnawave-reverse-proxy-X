"""Direct VLESS REALITY cascade, independent of reverse SSH and SS bridge.

Uses the same validated enrollment/backup/API/journal boundary as the existing
bridge. No persistent SSH tunnel. The exit listener is dedicated and restricted
to the verified entry IPv4; service user belongs only to its dedicated squad.
"""
from __future__ import annotations
import copy
import json
import os
from pathlib import Path
import re
import secrets
import time
import uuid
import ops_backup_checker
import ops_bridge as b
import ops_reverse_cascade as r

ACTIONS = frozenset("tunnels.direct."+x for x in ("catalog","plan","apply","status","recover","remove.plan","remove.apply"))
# Release gate: enable only after end-to-end remote qualification, not via a request.
SUPPORTED = ACTIONS
STATE_DIR = Path("/var/lib/remnawave-maintenance/direct-cascades")
PLAN_TTL = 300
ID = r.ID
require = b.require
BridgeError = b.BridgeError


def validate_spec(payload):
    if not isinstance(payload,dict) or payload.get("mode")!="direct" or "exitSourceHostUuid" not in payload:
        raise ValueError("Invalid direct cascade payload")
    spec=b.validate_spec({k:v for k,v in payload.items() if k != "exitSourceHostUuid"})
    spec["exitSourceHostUuid"]=b.uid(payload["exitSourceHostUuid"])
    require(spec["sourceHostUuid"] != spec["exitSourceHostUuid"],"Выберите разные исходные хосты.")
    return spec


def standard_source(inbound):
    require(inbound and not inbound["tag"].startswith(("RWX_CASCADE_","RWX_BRIDGE_","RWX_DIRECT_")),"Выберите обычный VLESS REALITY хост.")
    return inbound


def snapshot(panel,spec):
    snap=b.snapshot(panel,spec)
    standard_source(snap["sourceInbound"])
    n=panel.node(spec["exitUuid"]); p=panel.profile(snap["exitProfile"]["uuid"])
    h=panel.host(spec["exitSourceHostUuid"])
    require(n and h,"Исходный хост выхода недоступен.")
    inbound=standard_source(b.source_inbound(n,p,h))
    reality=inbound["streamSettings"]["realitySettings"]
    require(not reality.get("mldsa65Seed") and not reality.get("mldsa65Verify") and not reality.get("spiderX"),"Выберите обычный REALITY без дополнительных ключей.")
    server_name=h.get("sni") or reality.get("serverNames",[""])[0]
    require(b.fqdn(server_name) is not None,"У исходного хоста выхода нет корректного имени REALITY.")
    require(reality.get("target") or reality.get("dest"),"У исходного хоста выхода нет REALITY target.")
    snap["exitSourceInbound"]=inbound; snap["exitSourceHost"]=h; snap["exitServerName"]=server_name
    return snap


def direct_names(ident):
    require(isinstance(ident,str) and ID.fullmatch(ident),"Некорректная операция каскада.")
    s=ident[:16].upper()
    return {"entryTag":"RWX_DIRECT_IN_"+s,"exitTag":"RWX_DIRECT_VLESS_"+s,"outboundTag":"RWX_DIRECT_OUT_"+s}


def parse_keypair(raw):
    private=re.findall(r"(?m)^PrivateKey:\s*([A-Za-z0-9_-]{43})\s*$",raw)
    public=re.findall(r"(?m)^(?:Password \(PublicKey\)|PublicKey|Password):\s*([A-Za-z0-9_-]{43})\s*$",raw)
    require(len(private)==1 and len(public)==1 and private[0]!=public[0],"Xray не сформировал ключи REALITY.")
    return private[0],public[0]


def build_exit_config(snap,spec,names,private,short_id):
    require(re.fullmatch(r"[A-Za-z0-9_-]{43}",private) and re.fullmatch(r"[a-f0-9]{16}",short_id),"Некорректный ключ REALITY.")
    cfg=copy.deepcopy(snap["exitProfile"]["config"])
    tag=names["exitTag"]
    require(tag not in {i.get("tag") for i in cfg["inbounds"]+cfg["outbounds"]},"Тег каскада занят.")
    # Copy only the known-good exit REALITY target and name, not the old key or clients.
    old=snap["exitSourceInbound"]["streamSettings"]["realitySettings"]
    reality={"show":False,"serverNames":[snap["exitServerName"]],"privateKey":private,"shortIds":[short_id],"xver":old.get("xver",0)}
    reality["target" if "target" in old else "dest"]=old.get("target",old.get("dest"))
    cfg["inbounds"].append({"tag":tag,"listen":"0.0.0.0","port":spec["bridgePort"],"protocol":"vless","settings":{"clients":[],"decryption":"none","flow":"xtls-rprx-vision"},"streamSettings":{"network":"tcp","security":"reality","realitySettings":reality},"sniffing":{"enabled":True,"destOverride":["http","tls","quic"],"routeOnly":True}})
    cfg["routing"]=copy.deepcopy(cfg.get("routing",{})); prev=cfg["routing"].get("rules",[])
    cfg["routing"]["rules"]=r._blocks(cfg,snap["exitSourceInbound"]["tag"],tag)+[r._scoped(tag,{"outboundTag":"DIRECT"})]+prev
    return cfg


def build_entry_config(snap,spec,names,service_uuid,public,short_id):
    require(re.fullmatch(r"[A-Za-z0-9_-]{43}",public) and re.fullmatch(r"[a-f0-9]{16}",short_id),"Некорректный ключ REALITY.")
    require(b.public_ip(snap["exit"]["address"]),"Некорректный IP выхода.")
    cfg=copy.deepcopy(snap["entryProfile"]["config"])
    entry_tag,outbound_tag=names["entryTag"],names["outboundTag"]
    require(not {i.get("tag") for i in cfg["inbounds"]+cfg["outbounds"]}.intersection((entry_tag,outbound_tag)),"Тег каскада занят.")
    original=copy.deepcopy(snap["sourceInbound"]); source_tag=original["tag"]
    original.update(tag=entry_tag,port=spec["clientPort"],listen="0.0.0.0")
    original["settings"]["clients"]=[]
    original.setdefault("sniffing",{}).update(enabled=True,destOverride=["http","tls","quic"],routeOnly=True)
    cfg["inbounds"].append(original)
    cfg["outbounds"].append({"tag":outbound_tag,"protocol":"vless","settings":{"vnext":[{"address":snap["exit"]["address"],"port":spec["bridgePort"],"users":[{"id":b.uid(service_uuid),"encryption":"none","flow":"xtls-rprx-vision"}]}]},"streamSettings":{"network":"tcp","security":"reality","realitySettings":{"serverName":snap["exitServerName"],"fingerprint":"chrome","publicKey":public,"shortId":short_id,"spiderX":"/"}}})
    cfg["routing"]=copy.deepcopy(cfg.get("routing",{})); prev=cfg["routing"].get("rules",[])
    cfg["routing"]["rules"]=r._blocks(cfg,source_tag,entry_tag)+[r._scoped(entry_tag,{"outboundTag":outbound_tag})]+prev
    return cfg


class DirectRemote(b.Remote):
    validate_config=r.CascadeRemote.validate_config
    def keypair(self):
        # Output is consumed privately, never included in the operation response.
        return parse_keypair(self.run("docker exec remnanode /usr/local/bin/xray x25519"))


def preflight(panel,spec,ident,remote_factory=DirectRemote):
    snap=snapshot(panel,spec)
    re=remote_factory(snap["entry"]["address"],snap["entry"]["configuredAddress"])
    rx=remote_factory(snap["exit"]["address"],snap["exit"]["configuredAddress"])
    eg={"entry":re.preflight(spec["clientPort"]),"exit":rx.preflight(spec["bridgePort"])}
    require(eg["entry"]!=eg["exit"],"Ноды используют один внешний IP.")
    return snap,eg,re,rx

def apply(panel,spec,snap,egress,remote_entry,remote_exit,journal,backup_create=None,remote_factory=DirectRemote):
    ident=journal.data["id"]; names=direct_names(ident); suffix=ident[:16]
    try:
        journal.stage("backup")
        backup=(backup_create or (lambda: ops_backup_checker.dispatch("backup.create",{})))()
        require(backup.get("status")=="ok" and backup.get("pgRestoreList") is True,
                "Резервная копия не прошла проверку; изменений нет.")
        journal.data["backupId"]=backup.get("backup",{}).get("id"); journal.save()
        # Every side effect begins only after reread, not stale preview.
        require(b.digest(snapshot(panel,spec))==b.digest(snap),"Параметры изменились после бэкапа.")
        require(remote_entry.preflight(spec["clientPort"])==egress["entry"] and
                remote_exit.preflight(spec["bridgePort"])==egress["exit"],"Порты или внешний IP изменились.")
        journal.data["resolved"]={k:{i:snap[k][i] for i in ("uuid","address","configuredAddress","name")}
                                  for k in ("entry","exit")}
        journal.data["entryProfileUuid"]=snap["entryProfile"]["uuid"]
        journal.data["egress"]=egress; journal.save()

        journal.stage("exit_profile")
        keys=remote_exit.keypair()
        short_id=secrets.token_hex(8)
        xcfg=build_exit_config(snap,spec,names,keys[0],short_id)
        remote_exit.validate_config(xcfg)
        exit_in=b.change_profile(panel,journal,snap["exitProfile"],xcfg,names["exitTag"],snap["exit"]["uuid"])
        b.add_assignment(panel,journal,snap["exit"],exit_in)
        sq,_=b.create_squad(panel,journal,"RWX direct "+suffix,exit_in)
        service_uuid,_=r.create_service_user(panel,journal,"rwx_ds_"+suffix,sq,"RWX direct service "+ident)
        ecfg=build_entry_config(snap,spec,names,service_uuid,keys[1],short_id)
        remote_entry.validate_config(ecfg)

        # Exit VLESS port accepts only the confirmed entry IPv4, TCP.
        journal.stage("direct_firewall")
        r._firewall(journal,remote_exit,snap["exit"],spec["bridgePort"],egress["entry"],"rwx-bridge-"+ident+"-exit-tcp")
        journal.stage("direct_probe")
        def direct_probe():
            remote_entry.probe(ecfg["outbounds"][-1],egress["exit"])
        b.wait_probe(direct_probe,"Прямой VLESS REALITY не подтвердил выбранную выходную ноду.",attempts=8)

        journal.stage("entry_profile")
        entry_in=b.change_profile(panel,journal,snap["entryProfile"],ecfg,names["entryTag"],snap["entry"]["uuid"])
        b.add_assignment(panel,journal,snap["entry"],entry_in)
        test_sq,test_sq_item=b.create_squad(panel,journal,"RWX d test "+suffix,entry_in)
        test_user,test_user_item=b.create_user(panel,journal,"rwx_dt_"+suffix,test_sq,"RWX direct isolated probe "+ident)
        r._firewall(journal,remote_entry,snap["entry"],spec["clientPort"],"0.0.0.0/0","rwx-bridge-"+ident+"-entry")

        journal.stage("test_host")
        hidden_name="RWX d test host "+ident
        require(b.lookup_named(panel,"host",hidden_name) is None,"Служебное имя хоста занято.")
        host_item=journal.add({"kind":"host","name":hidden_name,"finalRemark":spec["remark"],"inbound":entry_in})
        body={"remark":hidden_name,"address":snap["entry"]["address"],"port":spec["clientPort"],
              "inbound":{"configProfileUuid":snap["entryProfile"]["uuid"],"configProfileInboundUuid":entry_in},
              "securityLayer":"DEFAULT","sni":snap["sourceHost"].get("sni"),
              "fingerprint":snap["sourceHost"].get("fingerprint") or "chrome",
              "isDisabled":True,"isHidden":True,"nodes":[spec["entryUuid"]],"tags":["CASCADE","DIRECT_CASCADE"],
              "internalSquads":{"mode":"ALLOW_ONLY","squads":[test_sq]}}
        host_uuid=b.uid(panel.request("POST","hosts",body)["uuid"]); journal.update(host_item,id=host_uuid)
        short=test_user.get("shortUuid")
        require(isinstance(short,str) and re.fullmatch(r"[A-Za-z0-9_-]{6,128}",short),"Некорректный ID тестовой подписки.")
        journal.stage("subscription_probe")
        def client_probe():
            raw=panel.request("GET","subscriptions/by-short-uuid/"+short+"/raw?withDisabledHosts=true")
            config=b.user_probe_config(raw,host_uuid,snap["entry"]["address"],spec["clientPort"])
            remote_exit.probe(config,egress["exit"])
        b.wait_probe(client_probe,"Тестовая подписка не подтвердила прямой каскад.")

        # This user is an ordinary member of an existing selected squad,
        # not a member of the temporary isolated test squad. Creating it
        # before the membership change exercises the same asynchronous
        # profile/user admission path as a pre-existing subscriber.
        journal.stage("prepare_member_probe")
        member_squad=spec["squadUuids"][0]
        member_name="rwx_do_"+suffix
        member_user,member_item=b.create_user(panel,journal,member_name,member_squad,"RWX direct ordinary probe "+ident)
        member_uuid=b.uid(member_user["vlessUuid"])
        member_short=member_user.get("shortUuid")
        require(isinstance(member_short,str) and re.fullmatch(r"[A-Za-z0-9_-]{6,128}",member_short),"Некорректный ID подписки обычного участника.")
        def member_identity():
            current=panel.user(member_name)
            require(current and current.get("description")==member_item["description"] and
                    b.uid(current["vlessUuid"])==member_uuid and current.get("shortUuid")==member_short and
                    b.ids(current.get("activeInternalSquads",[]))==[member_squad],
                    "Не подтверждена изоляция тестового обычного участника.")
        member_identity()

        journal.stage("attach_squads")
        final={"mode":"ALLOW_ONLY","squads":spec["squadUuids"]}
        panel.request("PATCH","hosts",{"uuid":host_uuid,"internalSquads":final,"isDisabled":True,"isHidden":True})
        for selected in snap["squads"]:
            cur=panel.squad(selected["uuid"]); old=selected["inbounds"]
            require(cur and b.ids(cur["inbounds"])==old,"Состав сквада изменился после проверки.")
            new=sorted(old+[entry_in])
            journal.add({"kind":"membership","uuid":selected["uuid"],"old":old,"new":new})
            panel.request("PATCH","internal-squads",{"uuid":selected["uuid"],"inbounds":new})
            require(b.ids(panel.squad(selected["uuid"])["inbounds"])==new,"Панель не сохранила состав сквада.")
        journal.stage("cleanup_probe")
        for item in (test_user_item,test_sq_item):
            b.clean_created(panel,item); journal.update(item,undone=True)

        def member_probe(hidden):
            # The raw API selects the exact host for this ordinary member.
            # Hidden inclusion affects only the admin export, not the real
            # Xray authentication: test the returned ordinary VLESS UUID.
            member_identity()
            current=panel.host(host_uuid)
            require(current and current.get("isDisabled") is hidden and current.get("isHidden") is hidden and
                    current.get("internalSquads",{}).get("mode")=="ALLOW_ONLY" and
                    sorted(current["internalSquads"]["squads"])==spec["squadUuids"] and
                    current.get("inbound",{}).get("configProfileInboundUuid")==entry_in,
                    "Хост или доступ сквадов изменились.")
            for selected in snap["squads"]:
                active=panel.squad(selected["uuid"])
                require(active and b.ids(active["inbounds"])==sorted(selected["inbounds"]+[entry_in]),
                        "Состав сквада изменился во время проверки.")
            raw=panel.request("GET","subscriptions/by-short-uuid/"+member_short+"/raw"+
                              ("?withDisabledHosts=true" if hidden else ""))
            config=b.user_probe_config(raw,host_uuid,snap["entry"]["address"],spec["clientPort"])
            require(config["settings"]["vnext"][0]["users"][0]["id"]==member_uuid,
                    "Подписка вернула не UUID обычного участника.")
            remote_exit.probe(config,egress["exit"])

        # PATCH of an internal squad only enqueues profile application;
        # panel DB state / isConnected do not establish node admission.
        # Keep the host hidden until the selected ordinary member truly
        # authenticates and reaches the exit after isolated squad cleanup.
        journal.stage("ordinary_member_hidden_probe")
        b.wait_probe(lambda:member_probe(True),"Обычный участник сквада не прошёл проверку до публикации.",attempts=6)

        journal.stage("publish")
        # Check the direct path again immediately before publication.
        direct_probe()
        require(not any(h.get("remark")==spec["remark"] and h.get("uuid")!=host_uuid for h in panel.hosts()),
                "Название хоста занято.")
        panel.request("PATCH","hosts",{"uuid":host_uuid,"remark":spec["remark"],
                   "isDisabled":False,"isHidden":False,"internalSquads":final})
        published=panel.host(host_uuid)
        require(published and published.get("remark")==spec["remark"] and
                published.get("isDisabled") is False and published.get("isHidden") is False and
                published.get("internalSquads",{}).get("mode")=="ALLOW_ONLY" and
                sorted(published["internalSquads"]["squads"])==spec["squadUuids"] and
                published.get("inbound",{}).get("configProfileInboundUuid")==entry_in,
                "Не удалось подтвердить публикацию хоста.")
        journal.stage("ordinary_member_published_probe")
        # Verify the same ordinary credential in the normal (not hidden)
        # subscription. A failed verification hides and rolls back the host.
        b.wait_probe(lambda:member_probe(False),"Опубликованная подписка обычного участника не прошла проверку.",attempts=6)
        journal.stage("cleanup_member_probe")
        b.clean_created(panel,member_item); journal.update(member_item,undone=True)
        journal.data.update(status="ok",stage="complete",hostUuid=host_uuid,
                            exitInboundUuid=exit_in,entryInboundUuid=entry_in,probeVerifiedAt=time.time())
        journal.save()
        return {"status":"ok","hostUuid":host_uuid,"operationId":ident,"mode":"direct",
                "entryInboundUuid":entry_in,"exitInboundUuid":exit_in,"backupId":journal.data["backupId"],
                "squads":spec["squadUuids"],"remark":spec["remark"],"directProbe":True,"vlessProbe":True}
    except Exception as exc:
        msg=str(exc) if isinstance(exc,BridgeError) else "Неожиданная ошибка операции каскада."
        stage=journal.data["stage"]
        return {"status":"error","operationId":ident,"stage":stage,"message":msg,
                "rollback":"complete" if journal.rollback(panel,remote_factory) else "manual_required"}


def _summary(d):
    return {"operationId":d["id"],"remark":d.get("spec",{}).get("remark"),"stage":d.get("stage"),
            "status":d.get("status"),"hostUuid":d.get("hostUuid"),"mode":"direct",
            "probeVerifiedAt":d.get("probeVerifiedAt")}


def _status(d,panel,remote_factory):
    result=_summary(d)
    if d.get("status")!="ok": return result
    res=d["resolved"]
    try:
        re=remote_factory(res["entry"]["address"],res["entry"]["configuredAddress"])
        profile=panel.profile(d["entryProfileUuid"])
        names=direct_names(d["id"])
        out=next(o for o in profile["config"]["outbounds"] if o.get("tag")==names["outboundTag"])
        require(out.get("protocol")=="vless" and out.get("streamSettings",{}).get("security")=="reality" and out["settings"]["vnext"][0]["address"]==res["exit"]["address"],"Исходящий каскад изменён.")
        re.probe(out,d["egress"]["exit"])
        host=panel.host(d["hostUuid"])
        result.update(status="ok",tunnelHealthy=True,hostPublished=bool(host and host.get("isDisabled") is False and host.get("isHidden") is False and host.get("inbound",{}).get("configProfileInboundUuid")==d["entryInboundUuid"]),checkScope="inter_node_vless_probe")
    except Exception:
        result.update(status="warning",tunnelHealthy=False,checkScope="inter_node_vless_probe")
    return result

def _safe_state_directory(directory):
    import stat
    directory.mkdir(mode=0o700,parents=True,exist_ok=True)
    s=directory.lstat()
    require(stat.S_ISDIR(s.st_mode) and not stat.S_ISLNK(s.st_mode) and
            s.st_uid==os.geteuid() and not(s.st_mode&0o077),"Некорректный каталог журнала каскада.")


def dispatch_registered(action, payload):
    """Fail closed even if a caller accidentally bypasses daemon registration."""
    if action not in SUPPORTED:
        raise ValueError("Direct cascade integration is not enabled")
    return dispatch(action, payload, experimental=True)


def dispatch(action,payload,*,directory=STATE_DIR,panel_factory=b.Panel,remote_factory=DirectRemote,
             backup_create=None,experimental=False):
    """Call directly in local fixture. No live registration until real tests.

    Production dispatch must be behind the host daemon's authenticated
    maintenance boundary, common mutation mutex, and plan approval UI.
    """
    if not experimental:
        raise ValueError("Direct cascade integration is not enabled")
    if action not in ACTIONS or not isinstance(payload,dict): raise ValueError("Invalid cascade action")
    import fcntl
    directory=Path(directory)
    _safe_state_directory(directory)
    fd=os.open(directory/".lock",os.O_CREAT|os.O_NOFOLLOW|os.O_RDWR,0o600)
    try:
        fcntl.flock(fd,fcntl.LOCK_EX)
        panel=panel_factory()
        ops=r._operations(directory)
        pending=[_summary(d) for d in ops if d.get("status") in ("applying","rollback_failed")]
        if action=="tunnels.direct.catalog":
            if payload: raise ValueError("Unexpected payload")
            cat=b.catalog(panel)
            # Do not offer already-created managed cascade inbounds as source.
            managed_hosts={d.get("hostUuid") for d in ops}
            for node in cat["nodes"]:
                n=panel.node(node["uuid"]); p=panel.profile(b.assignment(n)["activeConfigProfileUuid"])
                eligible=[]
                for h in node["sources"]:
                    source=panel.host(h["uuid"])
                    inbound=b.source_inbound(n,p,source) if source else None
                    if not inbound or h["uuid"] in managed_hosts or inbound["tag"].startswith(("RWX_CASCADE_","RWX_BRIDGE_","RWX_DIRECT_")):
                        continue
                    reality=inbound["streamSettings"]["realitySettings"]
                    # The same safe ordinary sources may be selected at either end.
                    if (not (reality.get("target") or reality.get("dest")) or not b.fqdn(source.get("sni") or reality["serverNames"][0]) or reality.get("mldsa65Seed") or reality.get("mldsa65Verify") or reality.get("spiderX")):
                        continue
                    eligible.append(h)
                node["sources"]=sorted(eligible,key=lambda h:(h.get("disabled") is True,h.get("hidden") is True,h.get("name","")))
                node["sourceCount"]=len(node["sources"])
                used=b.existing_ports(p["config"])|{n.get("port"),2222}
                node["suggestedClientPort"]=next((port for port in (8444,10443,14443,18443,24443,*range(30000,30101)) if port not in used),None)
                node["suggestedExitPort"]=next((port for port in (20080,20443,28443,*range(30101,30201)) if port not in used),None)
            return {**cat,"pendingOperations":pending,"managedCascades":[_summary(d) for d in ops if d.get("status") in ("ok","remove_intervention_required")]}
        if action in ("tunnels.direct.status","tunnels.direct.recover"):
            if set(payload)!={"operationId"} or not isinstance(payload["operationId"],str) or not ID.fullmatch(payload["operationId"]):
                raise ValueError("Invalid operation ID")
            d=next((v for v in ops if v["id"]==payload["operationId"]),None)
            require(d,"Журнал каскада не найден.")
            if action.endswith(".status"): return _status(d,panel,remote_factory)
            require(d["status"] in ("applying","rollback_failed"),"Нет незавершённой операции для восстановления.")
            j=r.Journal(directory/("operation-"+d["id"]+".json"),d)
            success=j.rollback(panel,remote_factory)
            return {"status":"ok" if success else "error","operationId":d["id"],"rollback":j.data["status"]}
        if action=="tunnels.direct.remove.plan":
            if set(payload)!={"operationId"} or not isinstance(payload["operationId"],str) or not ID.fullmatch(payload["operationId"]):
                raise ValueError("Invalid operation ID")
            d=next((v for v in ops if v["id"]==payload["operationId"]),None)
            require(d,"Журнал каскада не найден.")
            return b.plan_remove(panel,directory,d,"direct")
        if action=="tunnels.direct.remove.apply":
            if set(payload)!={"planId"} or not isinstance(payload["planId"],str) or not ID.fullmatch(payload["planId"]):
                raise ValueError("Invalid plan ID")
            op_id=b._consume_remove_plan(directory,payload["planId"],"direct")
            d=next((v for v in ops if v["id"]==op_id),None)
            require(d,"Журнал каскада не найден.")
            return b.apply_remove(panel,directory,directory/("operation-"+d["id"]+".json"),d,"direct",
                                  remote_factory=remote_factory,backup_create=backup_create)
        require(not pending,"Сначала восстановите незавершённую операцию каскада.")
        if action=="tunnels.direct.plan":
            spec=validate_spec(payload); ident=uuid.uuid4().hex
            snap,eg,*_=preflight(panel,spec,ident,remote_factory)
            require(not snap["sourceInbound"]["tag"].startswith(("RWX_CASCADE_","RWX_BRIDGE_","RWX_DIRECT_")),
                    "Выберите обычный VLESS REALITY исходный хост.")
            for old in directory.glob("plan-*.json"):
                if old.stat().st_mtime<time.time()-PLAN_TTL*2: old.unlink(missing_ok=True)
            b.write_state(directory/("plan-"+ident+".json"),{
                "id":ident,"createdAt":time.time(),"spec":spec,"digest":b.digest(snap),"egress":eg})
            return {"status":"ok","planId":ident,"expiresIn":PLAN_TTL,
                    "entry":snap["entry"]["name"],"exit":snap["exit"]["name"],
                    "entryIpv4":snap["entry"]["address"],"exitIpv4":snap["exit"]["address"],
                    **{k:spec[k] for k in ("clientPort","bridgePort","remark","mode")},
                    "squads":[s["name"] for s in snap["squads"]],
                    "message":"Прямой VLESS REALITY, без SSH-туннеля. Публикация только после двух проверок реального IP выхода.",
                    "steps":["Бэкап и проверка конфигов Xray","Отдельная входная и выходная запись VLESS, доступ к выходу только с IP входной ноды","Тест межузлового и клиентского маршрута; добавление нового хоста только в выбранные сквады"]}
        if set(payload)!={"planId"} or not isinstance(payload["planId"],str) or not ID.fullmatch(payload["planId"]):
            raise ValueError("Invalid plan ID")
        ident=payload["planId"]; path=directory/("plan-"+ident+".json")
        raw=b.read_private(path); require(raw,"Проверку нужно выполнить снова.")
        plan=json.loads(raw); path.unlink()
        require(plan["id"]==ident and 0<=time.time()-plan["createdAt"]<=PLAN_TTL,"Срок проверки истёк.")
        spec=validate_spec(plan["spec"]); snap,eg,re,rx=preflight(panel,spec,ident,remote_factory)
        require(b.digest(snap)==plan["digest"] and eg==plan["egress"],"Параметры изменились. Проверьте заново.")
        j=r.Journal(directory/("operation-"+ident+".json"),{"id":ident,"status":"applying","stage":"preflight","spec":spec,"undo":[]})
        require(not j.path.exists(),"Операция уже существует.")
        j.save()
        return apply(panel,spec,snap,eg,re,rx,j,backup_create,remote_factory)
    except BridgeError as exc:
        return {"status":"error","message":str(exc),"rollback":"not_needed"}
    finally:
        os.close(fd)
