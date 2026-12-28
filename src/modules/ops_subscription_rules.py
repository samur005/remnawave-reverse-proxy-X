"""Transactional, explicit global subscription settings with scoped rollback."""
from __future__ import annotations

import copy
import datetime
import json
import os
from pathlib import Path
import re
import stat
import time
import uuid

import ops_bridge as b
import ops_backup_checker
from ops_subscription_presets import PRESETS

SUPPORTED = {"subscriptionrules.status", "subscriptionrules.plan", "subscriptionrules.apply", "subscriptionrules.recover"}
STATE_DIR = Path("/var/lib/remnawave-maintenance/subscription-rules")
CLI_BACKUPS = Path("/usr/local/remnawave_reverse/subscription-rules")
TTL = 300
ID = re.compile(r"[a-f0-9]{32}\Z")
CLI_ID = re.compile(r"rules-\d{8}-\d{6}\.json\Z")
FIELDS = ("serveJsonAtBaseSubscription", "hwidSettings", "responseRules")


def require(ok, message):
    if not ok:
        raise b.BridgeError(message)


def ensure_dir(path):
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    s = path.lstat()
    require(stat.S_ISDIR(s.st_mode) and s.st_uid == os.geteuid() and not s.st_mode & 0o077,
            "Небезопасный каталог журнала подписок.")


def read(path):
    raw = b.read_private(path)
    require(raw is not None, "Журнал или архив настроек недоступен.")
    try:
        data = json.loads(raw)
    except ValueError:
        raise b.BridgeError("Повреждён JSON архива.") from None
    require(isinstance(data, dict), "Некорректный архив JSON.")
    return data


def panel_settings(panel):
    row = panel.request("GET", "subscription-settings")
    require(isinstance(row, dict) and all(f in row for f in FIELDS), "Панель вернула неполные настройки.")
    return {"uuid": b.uid(row.get("uuid")), **{f:copy.deepcopy(row[f]) for f in FIELDS}}


def valid_rules(rules):
    return isinstance(rules, dict) and rules.get("version") == "1" and isinstance(rules.get("rules"), list) and len(rules["rules"]) <= 500


def status_summary(row):
    rules = row.get("responseRules")
    hwid = row.get("hwidSettings")
    settings = rules.get("settings") if valid_rules(rules) else None
    return {
        "rulesCount": len(rules["rules"]) if valid_rules(rules) else None,
        "disablePaths": bool(settings.get("disableSubscriptionAccessByPath", False)) if isinstance(settings,dict) else (False if valid_rules(rules) else None),
        "serveJson": row.get("serveJsonAtBaseSubscription") if type(row.get("serveJsonAtBaseSubscription")) is bool else None,
        "hwidEnabled": hwid.get("enabled") if isinstance(hwid, dict) and type(hwid.get("enabled")) is bool else None,
        "hwidLimit": hwid.get("fallbackDeviceLimit") if isinstance(hwid, dict) and type(hwid.get("fallbackDeviceLimit")) is int else None,
        "ruleTypes": [b.label(r.get("responseType"), 30) for r in rules["rules"][:20] if isinstance(r,dict)] if valid_rules(rules) else []
    }


def parse_spec(payload):
    keys = {"preset","disablePaths","serveJson","hwidEnabled","hwidLimit","restoreId"}
    if set(payload) != keys:
        raise ValueError("Invalid rules fields")
    preset, restore = payload["preset"], payload["restoreId"]
    if preset not in ("unchanged", "standard", "strict", "allow_all") or not (restore is None or isinstance(restore,str) and (ID.fullmatch(restore) or CLI_ID.fullmatch(restore))):
        raise ValueError("Invalid preset or backup")
    if any(v is not None and type(v) is not bool for v in (payload["disablePaths"],payload["serveJson"],payload["hwidEnabled"])):
        raise ValueError("Invalid boolean")
    limit=payload["hwidLimit"]
    if limit is not None and (type(limit) is not int or not 1<=limit<=20):
        raise ValueError("Invalid HWID limit")
    if restore and (preset != "unchanged" or any(payload[k] is not None for k in ("disablePaths","serveJson","hwidEnabled","hwidLimit"))):
        raise ValueError("Restore must be a separate operation")
    return dict(payload)


def op_path(ident):
    if not isinstance(ident,str) or not ID.fullmatch(ident):
        raise ValueError("Invalid operation ID")
    return STATE_DIR / ("operation-"+ident+".json")


def load_backup(ident,row):
    if ID.fullmatch(ident):
        data=read(op_path(ident))
        require(data.get("id")==ident and data.get("state") in ("completed","rolled_back","not_applied") and data.get("uuid")==row["uuid"] and isinstance(data.get("before"),dict),
                "Архив не относится к текущим настройкам панели.")
        return copy.deepcopy(data["before"])
    if CLI_ID.fullmatch(ident):
        try:
            s=CLI_BACKUPS.lstat()
            require(stat.S_ISDIR(s.st_mode) and s.st_uid==os.geteuid() and not s.st_mode&0o022, "Небезопасный каталог старых копий.")
        except OSError:
            raise b.BridgeError("Старый архив не найден.") from None
        rules=read(CLI_BACKUPS/ident)
        require(valid_rules(rules),"Некорректные правила в старом архиве.")
        return {"responseRules":rules}
    raise ValueError("Invalid backup ID")


def desired(row,spec):
    if spec["restoreId"]:
        changes=load_backup(spec["restoreId"],row)
    else:
        changes={}
        rules=copy.deepcopy(row["responseRules"])
        if spec["preset"]!="unchanged":
            require(valid_rules(rules),"Сначала инициализируйте правила в штатном редакторе. API не позволяет откатить null.")
            settings=copy.deepcopy(rules.get("settings",{}))
            rules=copy.deepcopy(PRESETS[spec["preset"]])
            # As CLI: preserve the administrator-owned settings flag; retain future supported settings too.
            rules["settings"]=settings
            changes["responseRules"]=rules
        if spec["disablePaths"] is not None:
            require(valid_rules(rules) and rules["rules"],"Сначала настройте правила ответов.")
            rules.setdefault("settings",{})["disableSubscriptionAccessByPath"]=spec["disablePaths"]
            changes["responseRules"]=rules
        if spec["serveJson"] is not None:
            changes["serveJsonAtBaseSubscription"]=spec["serveJson"]
        if spec["hwidEnabled"] is not None or spec["hwidLimit"] is not None:
            require(isinstance(row["hwidSettings"],dict),"Сначала инициализируйте HWID в штатных настройках: API не позволяет откатить null.")
            hwid=copy.deepcopy(row["hwidSettings"])
            if spec["hwidEnabled"] is not None: hwid["enabled"]=spec["hwidEnabled"]
            if spec["hwidLimit"] is not None: hwid["fallbackDeviceLimit"]=spec["hwidLimit"]
            changes["hwidSettings"]=hwid
    require(all(f in FIELDS for f in changes), "Архив содержит неподдерживаемые поля.")
    changes={k:v for k,v in changes.items() if v != row[k]}
    require(all(row[k] is not None and v is not None for k,v in changes.items()), "API не поддерживает обратимое изменение поля null.")
    require(changes, "Нет изменений.")
    if "responseRules" in changes:
        require(valid_rules(changes["responseRules"]), "Некорректные правила ответа.")
    return changes


def pending_operations():
    result=[]
    files=list(STATE_DIR.glob("operation-*.json"))
    require(len(files)<=500,"Слишком много архивов; необходима проверка журнала.")
    for p in files:
        d=read(p)
        if d.get("state") in ("applying","rollback_failed"):
            require(ID.fullmatch(str(d.get("id",""))) and p==op_path(d["id"]),"Некорректный журнал.")
            result.append({"id":d["id"],"state":d["state"]})
    return result


def backups(row):
    out=[]
    for p in sorted(STATE_DIR.glob("operation-*.json"),key=lambda x:x.stat().st_mtime,reverse=True):
        d=read(p)
        if d.get("state") in ("completed","rolled_back","not_applied") and d.get("uuid")==row["uuid"] and ID.fullmatch(str(d.get("id",""))) and p==op_path(d["id"]):
            out.append({"id":d["id"],"createdAt":d.get("createdAt"),"fields":sorted(d["before"])})
            if len(out)==30: break
    try:
        s=CLI_BACKUPS.lstat()
        if stat.S_ISDIR(s.st_mode) and s.st_uid==os.geteuid() and not s.st_mode&0o022:
            for p in sorted(CLI_BACKUPS.glob("rules-*.json"),reverse=True)[:10]:
                if not CLI_ID.fullmatch(p.name):continue
                try:
                    if valid_rules(read(p)):
                        out.append({"id":p.name,"createdAt":p.name[6:-5],"fields":["responseRules"],"legacy":True})
                except b.BridgeError: pass
    except OSError: pass
    return out


def restore_operation(panel,path,d):
    try:
        current=panel_settings(panel)
        require(current["uuid"]==d["uuid"],"Параметры подписок заменены.")
        # Do not overwrite another administrator's concurrent changes.
        current_fields={f:current[f] for f in d["before"]}
        require(current_fields in (d["before"],d["after"]),"Настройки изменились сторонней операцией; автоматический откат остановлен.")
        if current_fields==d["after"]:
            panel.request("PATCH","subscription-settings",{"uuid":d["uuid"],**d["before"]})
            current=panel_settings(panel)
        require(all(current[f]==v for f,v in d["before"].items()),"Панель не подтвердила откат.")
        d["state"]="rolled_back"
        b.write_state(path,d)
        return True
    except Exception:
        d["state"]="rollback_failed"
        b.write_state(path,d)
        return False


def plan(panel,spec):
    row=panel_settings(panel)
    changes=desired(row,spec)
    ident=uuid.uuid4().hex
    for p in STATE_DIR.glob("plan-*.json"):
        if p.stat().st_mtime<time.time()-TTL*2: p.unlink(missing_ok=True)
    b.write_state(STATE_DIR/("plan-"+ident+".json"),{"id":ident,"createdAt":time.time(),"spec":spec,"digest":b.digest(row),"changesDigest":b.digest(changes)})
    return {"status":"ok","planId":ident,"expiresIn":TTL,"before":status_summary(row),"after":status_summary({**row,**changes}),"fields":sorted(changes)}


def apply(panel,ident):
    if not isinstance(ident,str) or not ID.fullmatch(ident):raise ValueError("Invalid plan ID")
    path=STATE_DIR/("plan-"+ident+".json")
    p=read(path);path.unlink()
    require(p.get("id")==ident and 0<=time.time()-p["createdAt"]<=TTL,"Срок проверки истёк.")
    row=panel_settings(panel)
    changes=desired(row,parse_spec(p["spec"]))
    require(b.digest(row)==p["digest"] and b.digest(changes)==p["changesDigest"],"Настройки изменились. Выполните проверку повторно.")
    backup=ops_backup_checker.dispatch("backup.create",{})
    require(backup.get("status")=="ok" and backup.get("pgRestoreList") is True,"Резервная копия базы не прошла проверку.")
    require(b.digest(panel_settings(panel))==p["digest"],"Настройки изменились во время резервного копирования.")
    op=uuid.uuid4().hex; path=op_path(op)
    d={"id":op,"uuid":row["uuid"],"createdAt":datetime.datetime.now(datetime.timezone.utc).isoformat(),"state":"applying",
       "before":{f:row[f] for f in changes},"after":changes,"backupId":(backup.get("backup") or {}).get("id")}
    b.write_state(path,d)
    try:
        panel.request("PATCH","subscription-settings",{"uuid":row["uuid"],**changes})
        stored=panel_settings(panel)
        require(all(stored[f]==v for f,v in changes.items()),"Панель не подтвердила изменение.")
        d["state"]="completed";b.write_state(path,d)
        return {"status":"ok","operationId":op,"backupId":d["backupId"],"current":status_summary(stored)}
    except Exception:
        restored=restore_operation(panel,path,d)
        return {"status":"error","message":"Не удалось подтвердить изменение правил подписки.","rollback":"rolled_back" if restored else "manual_required","operationId":op}


def dispatch(action,payload):
    if action not in SUPPORTED or not isinstance(payload,dict):raise ValueError("Invalid subscription rules action")
    try:
        ensure_dir(STATE_DIR)
        panel=b.Panel()
        if action=="subscriptionrules.status":
            if payload:raise ValueError("No payload accepted")
            row=panel_settings(panel)
            return {"status":"ok","current":status_summary(row),"backups":backups(row),"pendingOperations":pending_operations()}
        if action=="subscriptionrules.recover":
            if set(payload)!={"operationId"}:raise ValueError("Invalid operation ID")
            path=op_path(payload["operationId"]);d=read(path)
            require(d.get("id")==payload["operationId"] and d.get("state") in ("applying","rollback_failed"),"Нет незавершённой операции.")
            ok=restore_operation(panel,path,d)
            return {"status":"ok" if ok else "error","rollback":d["state"],"operationId":d["id"]}
        require(not pending_operations(),"Сначала завершите откат предыдущей операции.")
        if action=="subscriptionrules.plan":
            return plan(panel,parse_spec(payload))
        if set(payload)!={"planId"}:raise ValueError("Invalid plan ID")
        return apply(panel,payload["planId"])
    except b.BridgeError as e:
        return {"status":"error","message":str(e)}
