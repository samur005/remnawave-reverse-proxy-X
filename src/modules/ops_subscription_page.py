"""Safely toggle the local subscription page template; no changing image, API or routes.

Only the single known frontend index bind mount is managed. All Compose values
except that mount must compare equal in normalized configuration, and the
running image must already exist locally with the same immutable digest.
"""
from __future__ import annotations

import base64
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
import time
import uuid
import zlib

import ops_bridge as b
import ops_backup_checker
import ops_subscription_themes as themes

SUPPORTED={"subscriptionpage.status","subscriptionpage.plan","subscriptionpage.apply","subscriptionpage.recover"}
ROOTS=(Path("/opt/remnawave"),Path("/opt/subscription"))
STATE_DIR=Path("/var/lib/remnawave-maintenance/subscription-page")
ASSET=Path(__file__).with_name("ops_orion_index.html")
ASSET_SHA="131f5884e490394fa12c8048278874299075c139ef9289cc823f6f40d06f3029"
TARGET="/opt/app/frontend/index.html"
SERVICE="remnawave-subscription-page"
MANAGED="rwx-orion-index.html"
MANAGED_FILES={"orion":MANAGED, **{mode:"rwx-"+mode.replace("_","-")+"-index.html" for mode in themes.THEMES}}
PAGE_TARGETS=("standard",*MANAGED_FILES)
CLI_INDEX="index.html"
CONFIG_NAMES=("docker-compose.yml","docker-compose.override.yml","docker-compose.override.yaml")
ID=re.compile(r"[a-f0-9]{32}\Z")
IMAGE_ID=re.compile(r"sha256:[a-f0-9]{64}\Z")
TTL=300
ROOT_LIMIT=1024*1024

# EJS 6.0.1 is pinned to subscription-page-X/backend/package-lock.json.
# The production image bundles EJS in dist/main.js and has no node_modules/ejs;
# use the exact standalone browser module for a read-only synthetic render.
# Upstream: https://registry.npmjs.org/ejs/-/ejs-6.0.1.tgz (Apache-2.0)
# Unmodified ejs.min.js bytes are compressed below; SHA-256 verified at use.
# Full upstream license:
#
#                                  Apache License
#                            Version 2.0, January 2004
#                         http://www.apache.org/licenses/
#
#    TERMS AND CONDITIONS FOR USE, REPRODUCTION, AND DISTRIBUTION
#
#    1. Definitions.
#
#       "License" shall mean the terms and conditions for use, reproduction,
#       and distribution as defined by Sections 1 through 9 of this document.
#
#       "Licensor" shall mean the copyright owner or entity authorized by
#       the copyright owner that is granting the License.
#
#       "Legal Entity" shall mean the union of the acting entity and all
#       other entities that control, are controlled by, or are under common
#       control with that entity. For the purposes of this definition,
#       "control" means (i) the power, direct or indirect, to cause the
#       direction or management of such entity, whether by contract or
#       otherwise, or (ii) ownership of fifty percent (50%) or more of the
#       outstanding shares, or (iii) beneficial ownership of such entity.
#
#       "You" (or "Your") shall mean an individual or Legal Entity
#       exercising permissions granted by this License.
#
#       "Source" form shall mean the preferred form for making modifications,
#       including but not limited to software source code, documentation
#       source, and configuration files.
#
#       "Object" form shall mean any form resulting from mechanical
#       transformation or translation of a Source form, including but
#       not limited to compiled object code, generated documentation,
#       and conversions to other media types.
#
#       "Work" shall mean the work of authorship, whether in Source or
#       Object form, made available under the License, as indicated by a
#       copyright notice that is included in or attached to the work
#       (an example is provided in the Appendix below).
#
#       "Derivative Works" shall mean any work, whether in Source or Object
#       form, that is based on (or derived from) the Work and for which the
#       editorial revisions, annotations, elaborations, or other modifications
#       represent, as a whole, an original work of authorship. For the purposes
#       of this License, Derivative Works shall not include works that remain
#       separable from, or merely link (or bind by name) to the interfaces of,
#       the Work and Derivative Works thereof.
#
#       "Contribution" shall mean any work of authorship, including
#       the original version of the Work and any modifications or additions
#       to that Work or Derivative Works thereof, that is intentionally
#       submitted to Licensor for inclusion in the Work by the copyright owner
#       or by an individual or Legal Entity authorized to submit on behalf of
#       the copyright owner. For the purposes of this definition, "submitted"
#       means any form of electronic, verbal, or written communication sent
#       to the Licensor or its representatives, including but not limited to
#       communication on electronic mailing lists, source code control systems,
#       and issue tracking systems that are managed by, or on behalf of, the
#       Licensor for the purpose of discussing and improving the Work, but
#       excluding communication that is conspicuously marked or otherwise
#       designated in writing by the copyright owner as "Not a Contribution."
#
#       "Contributor" shall mean Licensor and any individual or Legal Entity
#       on behalf of whom a Contribution has been received by Licensor and
#       subsequently incorporated within the Work.
#
#    2. Grant of Copyright License. Subject to the terms and conditions of
#       this License, each Contributor hereby grants to You a perpetual,
#       worldwide, non-exclusive, no-charge, royalty-free, irrevocable
#       copyright license to reproduce, prepare Derivative Works of,
#       publicly display, publicly perform, sublicense, and distribute the
#       Work and such Derivative Works in Source or Object form.
#
#    3. Grant of Patent License. Subject to the terms and conditions of
#       this License, each Contributor hereby grants to You a perpetual,
#       worldwide, non-exclusive, no-charge, royalty-free, irrevocable
#       (except as stated in this section) patent license to make, have made,
#       use, offer to sell, sell, import, and otherwise transfer the Work,
#       where such license applies only to those patent claims licensable
#       by such Contributor that are necessarily infringed by their
#       Contribution(s) alone or by combination of their Contribution(s)
#       with the Work to which such Contribution(s) was submitted. If You
#       institute patent litigation against any entity (including a
#       cross-claim or counterclaim in a lawsuit) alleging that the Work
#       or a Contribution incorporated within the Work constitutes direct
#       or contributory patent infringement, then any patent licenses
#       granted to You under this License for that Work shall terminate
#       as of the date such litigation is filed.
#
#    4. Redistribution. You may reproduce and distribute copies of the
#       Work or Derivative Works thereof in any medium, with or without
#       modifications, and in Source or Object form, provided that You
#       meet the following conditions:
#
#       (a) You must give any other recipients of the Work or
#           Derivative Works a copy of this License; and
#
#       (b) You must cause any modified files to carry prominent notices
#           stating that You changed the files; and
#
#       (c) You must retain, in the Source form of any Derivative Works
#           that You distribute, all copyright, patent, trademark, and
#           attribution notices from the Source form of the Work,
#           excluding those notices that do not pertain to any part of
#           the Derivative Works; and
#
#       (d) If the Work includes a "NOTICE" text file as part of its
#           distribution, then any Derivative Works that You distribute must
#           include a readable copy of the attribution notices contained
#           within such NOTICE file, excluding those notices that do not
#           pertain to any part of the Derivative Works, in at least one
#           of the following places: within a NOTICE text file distributed
#           as part of the Derivative Works; within the Source form or
#           documentation, if provided along with the Derivative Works; or,
#           within a display generated by the Derivative Works, if and
#           wherever such third-party notices normally appear. The contents
#           of the NOTICE file are for informational purposes only and
#           do not modify the License. You may add Your own attribution
#           notices within Derivative Works that You distribute, alongside
#           or as an addendum to the NOTICE text from the Work, provided
#           that such additional attribution notices cannot be construed
#           as modifying the License.
#
#       You may add Your own copyright statement to Your modifications and
#       may provide additional or different license terms and conditions
#       for use, reproduction, or distribution of Your modifications, or
#       for any such Derivative Works as a whole, provided Your use,
#       reproduction, and distribution of the Work otherwise complies with
#       the conditions stated in this License.
#
#    5. Submission of Contributions. Unless You explicitly state otherwise,
#       any Contribution intentionally submitted for inclusion in the Work
#       by You to the Licensor shall be under the terms and conditions of
#       this License, without any additional terms or conditions.
#       Notwithstanding the above, nothing herein shall supersede or modify
#       the terms of any separate license agreement you may have executed
#       with Licensor regarding such Contributions.
#
#    6. Trademarks. This License does not grant permission to use the trade
#       names, trademarks, service marks, or product names of the Licensor,
#       except as required for reasonable and customary use in describing the
#       origin of the Work and reproducing the content of the NOTICE file.
#
#    7. Disclaimer of Warranty. Unless required by applicable law or
#       agreed to in writing, Licensor provides the Work (and each
#       Contributor provides its Contributions) on an "AS IS" BASIS,
#       WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or
#       implied, including, without limitation, any warranties or conditions
#       of TITLE, NON-INFRINGEMENT, MERCHANTABILITY, or FITNESS FOR A
#       PARTICULAR PURPOSE. You are solely responsible for determining the
#       appropriateness of using or redistributing the Work and assume any
#       risks associated with Your exercise of permissions under this License.
#
#    8. Limitation of Liability. In no event and under no legal theory,
#       whether in tort (including negligence), contract, or otherwise,
#       unless required by applicable law (such as deliberate and grossly
#       negligent acts) or agreed to in writing, shall any Contributor be
#       liable to You for damages, including any direct, indirect, special,
#       incidental, or consequential damages of any character arising as a
#       result of this License or out of the use or inability to use the
#       Work (including but not limited to damages for loss of goodwill,
#       work stoppage, computer failure or malfunction, or any and all
#       other commercial damages or losses), even if such Contributor
#       has been advised of the possibility of such damages.
#
#    9. Accepting Warranty or Additional Liability. While redistributing
#       the Work or Derivative Works thereof, You may choose to offer,
#       and charge a fee for, acceptance of support, warranty, indemnity,
#       or other liability obligations and/or rights consistent with this
#       License. However, in accepting such obligations, You may act only
#       on Your own behalf and on Your sole responsibility, not on behalf
#       of any other Contributor, and only if You agree to indemnify,
#       defend, and hold each Contributor harmless for any liability
#       incurred by, or claims asserted against, such Contributor by reason
#       of your accepting any such warranty or additional liability.
#
#    END OF TERMS AND CONDITIONS
#
#    APPENDIX: How to apply the Apache License to your work.
#
#       To apply the Apache License to your work, attach the following
#       boilerplate notice, with the fields enclosed by brackets "[]"
#       replaced with your own identifying information. (Don't include
#       the brackets!)  The text should be enclosed in the appropriate
#       comment syntax for the file format. We also recommend that a
#       file or class name and description of purpose be included on the
#       same "printed page" as the copyright notice for easier
#       identification within third-party archives.
#
#    Copyright [yyyy] [name of copyright owner]
#
#    Licensed under the Apache License, Version 2.0 (the "License");
#    you may not use this file except in compliance with the License.
#    You may obtain a copy of the License at
#
#        http://www.apache.org/licenses/LICENSE-2.0
#
#    Unless required by applicable law or agreed to in writing, software
#    distributed under the License is distributed on an "AS IS" BASIS,
#    WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
#    See the License for the specific language governing permissions and
#    limitations under the License.
EJS_SHA="8b40bb64829a2a2524bb1a86ac405368796433d6d171f1e6621eef9fe8cba74e"
EJS_ZLIB_B64=(
    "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"
)


# Fixed synthetic EJS fixture. No customer subscription data is requested or logged.
def render_script(template=None):
    raw=zlib.decompress(base64.b64decode(EJS_ZLIB_B64,validate=True))
    require(sha(raw)==EJS_SHA,"Неверная контрольная сумма EJS.")
    if template is None:
        source="require('node:fs').readFileSync("+json.dumps(TARGET)+",'utf8')"
    else:
        require(isinstance(template,bytes) and len(template)<=ROOT_LIMIT,"Некорректный тестовый шаблон.")
        # Data is not executable JS. Base64 of the fixed pinned HTML asset.
        source="Buffer.from("+json.dumps(base64.b64encode(template).decode("ascii"))+",'base64').toString('utf8')"
    return raw + ("\nconst input="+source+";"+
        "const fixture={response:{isFound:false}};"+
        "const html=module.exports.render(input,{metaTitle:'Rwx Test',metaDescription:'Rwx Test',panelData:Buffer.from(JSON.stringify(fixture)).toString('base64')});"+
        "if(!html.includes('Rwx Test')||!html.includes('</html>')) process.exit(1);").encode()


def require(ok,msg):
    if not ok: raise b.BridgeError(msg)


def sha(raw): return hashlib.sha256(raw).hexdigest()


def safe_dir(path,private=False):
    s=path.lstat()
    require(stat.S_ISDIR(s.st_mode) and s.st_uid==os.geteuid() and not s.st_mode&(0o077 if private else 0o022),"Небезопасный каталог страницы подписки.")


def safe_read(path,limit=ROOT_LIMIT):
    try:
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
        with os.fdopen(fd,"rb") as f:
            s=os.fstat(f.fileno())
            require(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and s.st_uid==os.geteuid() and not s.st_mode&0o022 and s.st_size<=limit,"Небезопасный файл страницы подписки.")
            v=f.read(limit+1)
            require(len(v)<=limit,"Файл страницы слишком большой.")
            return v,stat.S_IMODE(s.st_mode)
    except OSError:
        raise b.BridgeError("Файл страницы или Compose недоступен.") from None


def asset_digest(mode):
    if mode=="orion":return ASSET_SHA
    if mode not in themes.DIGESTS:raise ValueError("Invalid generated template mode")
    return themes.DIGESTS[mode]


def asset(mode="orion"):
    raw,_=safe_read(ASSET)
    require(sha(raw)==ASSET_SHA,"Контрольная сумма Orion не совпадает. Обновите пакет панели.")
    if mode=="orion":return raw
    raw=themes.build_variant(raw,mode)
    require(sha(raw)==asset_digest(mode),"Контрольная сумма темы не совпадает. Обновите пакет панели.")
    return raw


def run(cmd,root=None,stdin=None,timeout=30):
    try:
        p=subprocess.run(cmd,cwd=root,input=stdin,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                         timeout=timeout,check=False)
        require(p.returncode==0 and len(p.stdout)<=12*1024*1024,"Команда Docker завершилась ошибкой.")
        return p.stdout
    except (OSError,subprocess.SubprocessError):
        raise b.BridgeError("Docker недоступен или превышено время ожидания.") from None


def parse(raw):
    try:return json.loads(raw)
    except ValueError:raise b.BridgeError("Docker вернул некорректный JSON.") from None


def inspect_container():
    rows=parse(run(["docker","inspect","--type","container",SERVICE]))
    require(isinstance(rows,list) and len(rows)==1 and rows[0].get("Name")=="/"+SERVICE,"Контейнер страницы не найден.")
    return rows[0]


def index_mount(volumes):
    mounts=[]
    for v in volumes:
        require(isinstance(v,dict),"Неизвестный формат Compose volume.")
        target=v.get("target") or v.get("Destination")
        require(isinstance(target,str),"Неизвестный путь тома.")
        if target==TARGET:mounts.append(v)
        elif TARGET.startswith(target.rstrip("/")+"/") or target.startswith(TARGET+"/"):
            raise b.BridgeError("Другой том перекрывает frontend/index.html.")
    require(len(mounts)<=1,"Несколько томов frontend/index.html.")
    return mounts[0] if mounts else None


def compose_args(root,project,files):
    cmd=["docker","compose","--project-directory",str(root),"--project-name",project]
    for f in files:cmd.extend(["-f",str(f)])
    return cmd


def compose_config(root,project,files):
    config=parse(run(compose_args(root,project,files)+["config","--format","json"],root=root))
    require(isinstance(config,dict) and isinstance(config.get("services",{}).get(SERVICE),dict),"Сервис страницы отсутствует в Compose.")
    return config


def files_from_labels(labels):
    directory=labels.get("com.docker.compose.project.working_dir")
    require(directory in [str(x) for x in ROOTS],"Нестандартный каталог Compose; используйте штатный rr.")
    root=Path(directory);safe_dir(root)
    project=labels.get("com.docker.compose.project")
    require(isinstance(project,str) and re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,80}",project),"Нестандартный проект Compose.")
    raw=labels.get("com.docker.compose.project.config_files","")
    require(isinstance(raw,str),"Неизвестные Compose-файлы.")
    files=[Path(x) for x in raw.split(",")]
    require(len(files) in (1,2) and files[0]==root/CONFIG_NAMES[0] and all(x.parent==root and x.name in CONFIG_NAMES for x in files) and len(set(files))==len(files),"Неизвестные Compose-файлы.")
    # The panel may have been redeployed with a later canonical override
    # while the untouched page container still advertises only the base file.
    # Include exactly one canonical override if present; normalized equivalence
    # of the subscription service and resource definitions is checked below.
    labeled=list(files)
    extras=[root/name for name in CONFIG_NAMES[1:] if (root/name).exists() or (root/name).is_symlink()]
    require(len(extras)<=1,"Несколько Compose override; нужна ручная проверка.")
    for extra in extras:
        if extra not in files:files.append(extra)
    return root,project,files,labeled


def verify_later_override(original, effective):
    require(original["services"][SERVICE]==effective["services"][SERVICE],
            "Новый Compose override изменяет сервис подписки; требуется ручная проверка.")
    for key in ("networks","volumes","configs","secrets"):
        require(original.get(key,{})==effective.get(key,{}),
                "Новый Compose override меняет общие ресурсы; требуется ручная проверка.")
    # 'depends_on' is part of the service equality above. A panel-only image
    # or bind mount override is safe: up always uses --no-deps and never
    # changes a dependent service or top-level resource.


def configured_mount(root,config):
    svc=config["services"][SERVICE]
    require(svc.get("container_name")==SERVICE,"Не совпадает имя контейнера страницы.")
    mount=index_mount(svc.get("volumes",[]))
    if not mount:return None
    require(mount.get("type")=="bind" and mount.get("source") in [str(root/x) for x in (CLI_INDEX,*MANAGED_FILES.values())],"Пользовательский том не управляется безопасным мастером.")
    source=Path(mount["source"]);raw,_=safe_read(source)
    return {"source":str(source),"digest":sha(raw),"readOnly":mount.get("read_only") is True}


def current():
    c=inspect_container()
    require(c.get("State",{}).get("Running") is True,"Страница подписки не запущена.")
    require(c.get("State",{}).get("Health",{}).get("Status","healthy")=="healthy","Страница подписки не прошла проверку здоровья.")
    labels=c.get("Config",{}).get("Labels",{})
    require(labels.get("com.docker.compose.service")==SERVICE,"Контейнер не принадлежит ожидаемому сервису Compose.")
    root,project,files,labeled_files=files_from_labels(labels)
    content={p.name:safe_read(p) for p in files}
    config=compose_config(root,project,files)
    if labeled_files!=files:verify_later_override(compose_config(root,project,labeled_files),config)
    svc=config["services"][SERVICE]; image=svc.get("image")
    require(isinstance(image,str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:/@-]{0,240}",image),"Неожиданное имя образа.")
    ident=c.get("Image")
    require(isinstance(ident,str) and IMAGE_ID.fullmatch(ident),"Неожиданный digest контейнера.")
    images=parse(run(["docker","image","inspect",image]))
    require(isinstance(images,list) and len(images)==1 and images[0].get("Id")==ident,"Локальный тег образа изменился. Автоматический перезапуск запрещён.")
    mount=configured_mount(root,config)
    live=index_mount(c.get("Mounts",[]))
    require(bool(live)==bool(mount) and (not mount or live.get("Type")=="bind" and live.get("Source")==mount["source"] and live.get("RW") is (not mount["readOnly"])),"Фактические тома не совпадают с Compose.")
    mode="standard" if mount is None else next((kind for kind in MANAGED_FILES if mount["digest"]==asset_digest(kind)),"custom")
    snap={"root":str(root),"project":project,"files":[p.name for p in files],"configDigests":{k:sha(v[0]) for k,v in content.items()},"configDigest":b.digest(config),
          "containerId":c.get("Id"),"imageId":ident,"mount":mount,"mode":mode}
    return snap,config,content


def snapshot_public(s):
    return {"mode":s["mode"],"containerHealthy":True,"templateDigest":s["mount"]["digest"] if s["mount"] else None}


def split_lines(raw):
    try:txt=raw.decode("utf8")
    except UnicodeError:raise b.BridgeError("Compose не UTF-8.") from None
    require("\r" not in txt and "\t" not in txt and txt.endswith("\n"),"Нестандартное форматирование Compose.")
    return txt.splitlines(keepends=True)


def service_bounds(lines, required=False):
    # Limit modifications to the conventional rr block. Compose's normalized
    # before/after comparison below is the final authoritative safety check.
    svc_lines=[i for i,line in enumerate(lines) if line.rstrip()=="  "+SERVICE+":"]
    require(len(svc_lines)<=1 and (svc_lines or not required),"Нестандартное объявление сервиса.")
    if not svc_lines:return None
    start=svc_lines[0]
    require(any(line.rstrip()=="services:" for line in lines[:start]),"Сервис вне стандартного блока services.")
    end=next((i for i in range(start+1,len(lines)) if re.match(r"^(?:[^ #\n]| {2}[^ #\n])",lines[i])),len(lines))
    return start,end


MOUNT_NAMES="|".join(re.escape(name) for name in (CLI_INDEX,*MANAGED_FILES.values()))
MOUNT_LINE=re.compile(r"^      - (?P<quote>['\"]?)(?:\./)?(?P<name>"+MOUNT_NAMES+r"):/opt/app/frontend/index\.html(?::(?:ro|rw))?(?P=quote)\s*(?:#.*)?\n$")


def edit_compose(raw,remove=False,add=False,required=False,asset_name=MANAGED):
    require(asset_name in MANAGED_FILES.values(),"Неизвестный файл шаблона.")
    lines=split_lines(raw)
    bounds=service_bounds(lines,required=required)
    if not bounds:
        require(not add,"Не найден сервис страницы.")
        return raw,0
    start,end=bounds
    vol=[i for i in range(start+1,end) if lines[i].rstrip()=="    volumes:"]
    require(len(vol)<=1,"Нестандартный блок volumes.")
    mounts=[]
    if vol:
        v=vol[0]
        ve=next((i for i in range(v+1,end) if re.match(r"^ {4}[^ #\n]",lines[i])),end)
        mounts=[i for i in range(v+1,ve) if MOUNT_LINE.fullmatch(lines[i])]
        require(len(mounts)<=1,"Несколько строк frontend/index.html.")
        if mounts:
            require(remove,"Обнаружен существующий том.")
            idx=mounts[0]
            del lines[idx]
            ve-=1
            if add:
                lines.insert(idx,"      - ./"+asset_name+":"+TARGET+":ro\n")
            elif not any(l.strip() and not l.lstrip().startswith("#") for l in lines[v+1:ve]):
                # Remove the now-empty YAML field, leave unrelated comments.
                del lines[v]
        elif add:
            lines.insert(ve,"      - ./"+asset_name+":"+TARGET+":ro\n")
    elif add:
        require(not any(re.match(r"^ {4}volumes\s*:",l) for l in lines[start:end]),"Неподдерживаемый синтаксис volumes.")
        lines[end:end]=["    volumes:\n","      - ./"+asset_name+":"+TARGET+":ro\n"]
    return "".join(lines).encode(),len(mounts)


def without_index(config):
    other=copy.deepcopy(config)
    svc=other["services"][SERVICE]
    volumes=[v for v in svc.get("volumes",[]) if v.get("target")!=TARGET]
    if volumes:svc["volumes"]=volumes
    else:svc.pop("volumes",None)
    return other


def proposed(s,config,content,target):
    root,project=Path(s["root"]),s["project"]
    require(target in PAGE_TARGETS and target!=s["mode"],"Нет изменения шаблона.")
    managed_name=MANAGED_FILES.get(target,MANAGED)
    if target!="standard":
        rendered=asset(target)
        p=root/managed_name
        if p.exists() or p.is_symlink():require(sha(safe_read(p)[0])==asset_digest(target),"Файл шаблона изменён сторонней стороной.")
        # Verify exact EJS compilation on the existing installed page image.
        run(["docker","exec","-i",SERVICE,"node","-"],stdin=render_script(rendered))
    changes={};removed=0
    # If old mount is in an override, remove there, add to base. All other
    # Compose fields must compare equal after normalized parsing.
    for i,name in enumerate(s["files"]):
        raw,mode=content[name]
        data,n=edit_compose(raw,remove=True,add=(i==0 and target!="standard"),required=(i==0),asset_name=managed_name)
        changes[name]=(data,mode);removed+=n
    require(removed==(1 if s["mount"] else 0),"Не удалось однозначно определить строку старого тома.")
    with _staged(root,changes) as paths:
        new=compose_config(root,project,paths)
    require(without_index(config)==without_index(new),"Изменяется не только шаблон страницы. Операция запрещена.")
    mount=index_mount(new["services"][SERVICE].get("volumes",[]))
    require((mount is None and target=="standard") or (target!="standard" and mount and mount.get("type")=="bind" and mount.get("source")==str(root/managed_name) and mount.get("read_only") is True),"Неверный результат Compose.")
    return changes


class _staged:
    def __init__(self,root,changes):self.root=root;self.changes=changes;self.paths=[]
    def __enter__(self):
        try:
            for data,mode in self.changes.values():
                fd,name=tempfile.mkstemp(prefix=".rwx-subpage-preview-",suffix=".yml",dir=self.root)
                p=Path(name);self.paths.append(p)
                with os.fdopen(fd,"wb") as f:f.write(data)
            return self.paths
        except BaseException:
            self.__exit__();raise
    def __exit__(self,*_):
        for p in self.paths:p.unlink(missing_ok=True)


def atomic_write(path,data,mode):
    fd,name=tempfile.mkstemp(prefix=".rwx-subpage-",dir=path.parent)
    temp=Path(name)
    try:
        with os.fdopen(fd,"wb") as f:
            os.fchmod(f.fileno(),mode)
            f.write(data);f.flush();os.fsync(f.fileno())
        temp.replace(path)
        d=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY)
        try:os.fsync(d)
        finally:os.close(d)
    finally:temp.unlink(missing_ok=True)


def ensure_state():
    STATE_DIR.mkdir(mode=0o700,parents=True,exist_ok=True);safe_dir(STATE_DIR,True)


def read_journal(path):
    raw=b.read_private(path)
    require(raw is not None,"Журнал страницы недоступен.")
    return parse(raw)


def op_path(ident):
    if not isinstance(ident,str) or not ID.fullmatch(ident):raise ValueError("Invalid operation ID")
    return STATE_DIR/("operation-"+ident+".json")


def pending():
    out=[]
    for p in STATE_DIR.glob("operation-*.json"):
        d=read_journal(p)
        if d.get("state") in ("applying","rollback_failed"):
            require(ID.fullmatch(str(d.get("id",""))) and p==op_path(d["id"]),"Некорректный журнал страницы.")
            out.append({"id":d["id"],"state":d["state"]})
    return out


def recreate(root,project,files,expected_image,expected_mount,expected_mode):
    run(compose_args(root,project,files)+["up","-d","--no-deps","--pull","never","--no-build","--force-recreate",SERVICE],root=root,timeout=150)
    for _ in range(45):
        try:
            c=inspect_container()
            live=index_mount(c.get("Mounts",[]))
            mount_ok=(live is None and expected_mount is None) or (live and expected_mount and live.get("Source")==expected_mount["source"] and live.get("RW") is (not expected_mount["readOnly"]) and live.get("Type")=="bind")
            state=c.get("State",{})
            health=state.get("Health",{}).get("Status")
            if c.get("Image")==expected_image and mount_ok and state.get("Running") is True and health in (None,"healthy"):
                run(["docker","exec","-i",SERVICE,"node","-"],stdin=render_script())
                # The local page health endpoint is only accessible from within
                # the page container, not from the panel network.
                run(["docker","exec",SERVICE,"node","-e","fetch('http://127.0.0.1:'+(process.env.APP_PORT||3010)+'/internal/health').then(async r=>{if(!r.ok||await r.text()!=='OK')process.exit(1)}).catch(()=>process.exit(1))"])
                if expected_mode in MANAGED_FILES:
                    require(sha(safe_read(Path(expected_mount["source"]))[0])==asset_digest(expected_mode),"Шаблон страницы изменён.")
                return
        except b.BridgeError:pass
        time.sleep(2)
    raise b.BridgeError("Страница подписки не прошла проверку после запуска.")


def restore_journal(path,d):
    try:
        s=d["snapshot"];root=Path(s["root"])
        require(root in ROOTS and re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,80}",s["project"]),"Некорректное состояние журнала.")
        safe_dir(root)
        files=s["files"]
        require(files and files[0]==CONFIG_NAMES[0] and set(files)<=set(CONFIG_NAMES),"Некорректные пути в журнале.")
        # Refuse to overwrite any file edited by another administrator.
        for name in files:
            raw,_=safe_read(root/name)
            require(sha(raw) in (s["configDigests"][name],d["afterDigests"][name]),"Compose изменён сторонней операцией.")
        if s["mount"]:
            require(sha(safe_read(Path(s["mount"]["source"]))[0])==s["mount"]["digest"],"Старый шаблон изменён сторонней операцией.")
        # Ensure image tag has not changed; never pull or replace the image.
        config=compose_config(root,s["project"],[root/n for n in files])
        image=config["services"][SERVICE]["image"]
        images=parse(run(["docker","image","inspect",image]))
        require(len(images)==1 and images[0].get("Id")==s["imageId"],"Локальный образ изменился.")
        for name in files:
            data=base64.b64decode(d["before"][name]["data"],validate=True)
            require(sha(data)==s["configDigests"][name],"Архив повреждён.")
            if sha(safe_read(root/name)[0])!=sha(data):
                atomic_write(root/name,data,d["before"][name]["mode"])
        recreate(root,s["project"],[root/n for n in files],s["imageId"],s["mount"],s["mode"])
        if d["createdAsset"]:
            mode=d.get("target")
            require(mode in MANAGED_FILES,"Некорректная цель журнала.")
            p=root/MANAGED_FILES[mode]
            if p.exists() and sha(safe_read(p)[0])==asset_digest(mode):p.unlink()
        d["state"]="rolled_back";b.write_state(path,d);return True
    except Exception:
        d["state"]="rollback_failed";b.write_state(path,d);return False


def do_apply(ident):
    if not isinstance(ident,str) or not ID.fullmatch(ident):raise ValueError("Invalid plan ID")
    pp=STATE_DIR/("plan-"+ident+".json");p=read_journal(pp);pp.unlink()
    require(p.get("id")==ident and 0<=time.time()-p["createdAt"]<=TTL,"Срок проверки истёк.")
    s,config,content=current()
    require(b.digest(s)==p["digest"],"Compose или контейнер изменился. Проверьте повторно.")
    target=p["target"];new=proposed(s,config,content,target)
    backup=ops_backup_checker.dispatch("backup.create",{})
    require(backup.get("status")=="ok" and backup.get("pgRestoreList") is True,"Резервная копия базы не прошла проверку.")
    require(b.digest(current()[0])==p["digest"],"Compose изменился во время резервного копирования.")
    root=Path(s["root"]); managed=root/MANAGED_FILES.get(target,MANAGED)
    op=uuid.uuid4().hex;path=op_path(op)
    d={"id":op,"state":"applying","snapshot":s,"target":target,"backupId":(backup.get("backup") or {}).get("id"),
       "before":{name:{"data":base64.b64encode(raw).decode(),"mode":mode} for name,(raw,mode) in content.items()},
       "afterDigests":{name:sha(raw) for name,(raw,_) in new.items()},"createdAsset":target!="standard" and not managed.exists()}
    b.write_state(path,d)
    try:
        if target!="standard":
            if d["createdAsset"]:
                # No existing managed asset is ever overwritten.
                fd=os.open(managed,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o644)
                with os.fdopen(fd,"wb") as f:
                    os.fchmod(f.fileno(),0o644);f.write(asset(target));f.flush();os.fsync(f.fileno())
            else:require(sha(safe_read(managed)[0])==asset_digest(target),"Шаблон изменился.")
        for name,(raw,mode) in new.items():
            existing,_=safe_read(root/name)
            require(sha(existing)==s["configDigests"][name],"Compose изменился.")
            if existing!=raw:atomic_write(root/name,raw,mode)
        expected=None if target=="standard" else {"source":str(managed),"readOnly":True}
        recreate(root,s["project"],[root/n for n in s["files"]],s["imageId"],expected,target)
        require(current()[0]["mode"]==target,"Страница не подтвердила новый шаблон.")
        d["state"]="completed";b.write_state(path,d)
        return {"status":"ok","mode":target,"backupId":d["backupId"],"operationId":op}
    except Exception:
        restored=restore_journal(path,d)
        return {"status":"error","message":"Не удалось применить шаблон страницы.","rollback":"rolled_back" if restored else "manual_required","operationId":op}


def dispatch(action,payload):
    if action not in SUPPORTED or not isinstance(payload,dict):raise ValueError("Invalid subscription page action")
    try:
        ensure_state()
        if action=="subscriptionpage.status":
            if payload:raise ValueError("No payload accepted")
            unfinished=pending()
            if unfinished:return {"status":"ok","mode":"unknown","pendingOperations":unfinished}
            s,_,_=current()
            return {"status":"ok",**snapshot_public(s),"pendingOperations":[]}
        if action=="subscriptionpage.recover":
            if set(payload)!={"operationId"}:raise ValueError("Invalid operation ID")
            path=op_path(payload["operationId"]);d=read_journal(path)
            require(d.get("id")==payload["operationId"] and d.get("state") in ("applying","rollback_failed"),"Нет незавершённой операции.")
            ok=restore_journal(path,d)
            return {"status":"ok" if ok else "error","rollback":d["state"],"operationId":d["id"]}
        require(not pending(),"Сначала завершите откат предыдущей операции.")
        if action=="subscriptionpage.plan":
            if set(payload)!={"target"} or payload["target"] not in PAGE_TARGETS:raise ValueError("Invalid page target")
            s,c,raw=current();target=payload["target"]
            new=proposed(s,c,raw,target)
            for x in STATE_DIR.glob("plan-*.json"):
                if x.stat().st_mtime<time.time()-TTL*2:x.unlink(missing_ok=True)
            ident=uuid.uuid4().hex
            b.write_state(STATE_DIR/("plan-"+ident+".json"),{"id":ident,"createdAt":time.time(),"digest":b.digest(s),"target":target})
            return {"status":"ok","planId":ident,"expiresIn":TTL,"before":s["mode"],"after":target,"recreateService":SERVICE,
                    "changedFiles":[n for n,(data,_) in new.items() if data!=raw[n][0]],"templateDigest":asset_digest(target) if target!="standard" else None}
        if set(payload)!={"planId"}:raise ValueError("Invalid plan ID")
        return do_apply(payload["planId"])
    except (b.BridgeError,OSError) as exc:
        return {"status":"error","message":str(exc) if isinstance(exc,b.BridgeError) else "Файл страницы недоступен."}
