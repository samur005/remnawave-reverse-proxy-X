"""Regression tests: no production service or credentials accessed."""
import copy
import hashlib
import json
from pathlib import Path
import subprocess
import shutil
import sys
import tempfile
import unittest
from unittest.mock import patch, Mock

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"src/modules"))
import ops_subscription_rules as rules
import ops_subscription_page as page
import ops_daemon
import ops_bridge as b

BASE={"uuid":"11111111-2222-4333-8444-555555555555","serveJsonAtBaseSubscription":False,
      "responseRules":copy.deepcopy(rules.PRESETS["standard"]),
      "hwidSettings":{"enabled":False,"fallbackDeviceLimit":3,"maxDevicesAnnounce":"keep"}}
SPEC={"preset":"unchanged","disablePaths":None,"serveJson":None,"hwidEnabled":None,"hwidLimit":None,"restoreId":None}


class FakePanel:
    def __init__(self):self.current=copy.deepcopy(BASE);self.patch=[];self.fail_once=False
    def request(self,method,path,body=None):
        assert path=="subscription-settings"
        if method=="GET":return copy.deepcopy(self.current)
        assert method=="PATCH"
        self.patch.append(copy.deepcopy(body))
        self.current.update(copy.deepcopy(body))
        if self.fail_once:self.fail_once=False;raise b.BridgeError("Synthetic lost response")
        return copy.deepcopy(self.current)


class RuleTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.path=Path(self.temp.name)
        self.directory=patch.object(rules,"STATE_DIR",self.path)
        self.directory.start();self.addCleanup(self.directory.stop);self.addCleanup(self.temp.cleanup)
        self.panel=FakePanel()
        self.backup=patch.object(rules.ops_backup_checker,"dispatch",return_value={"status":"ok","pgRestoreList":True,"backup":{"id":"fixture"}})
        self.mock_backup=self.backup.start();self.addCleanup(self.backup.stop)
    def test_strict_preset_keeps_other_settings(self):
        self.panel.current["responseRules"]["settings"]["disableSubscriptionAccessByPath"]=True
        spec=rules.parse_spec({**SPEC,"preset":"strict"})
        desired=rules.desired(self.panel.current,spec)
        self.assertEqual(list(desired),["responseRules"])
        self.assertTrue(desired["responseRules"]["settings"]["disableSubscriptionAccessByPath"])
        self.assertEqual(len(desired["responseRules"]["rules"]),8)
        self.assertEqual(desired["responseRules"]["rules"][-1]["responseType"],"STATUS_CODE_404")
        self.assertFalse(self.panel.current["hwidSettings"]["enabled"])
    def test_changes_only_requested_fields_and_preserves_announce(self):
        desired=rules.desired(self.panel.current,{**SPEC,"hwidLimit":7,"hwidEnabled":True})
        self.assertEqual(desired,{"hwidSettings":{"enabled":True,"fallbackDeviceLimit":7,"maxDevicesAnnounce":"keep"}})
    def test_no_null_rollback_or_untrusted_payload(self):
        for key,v in [("hwidLimit",True),("hwidLimit",0),("hwidEnabled",1),("preset","other"),("restoreId","../secret")]:
            with self.assertRaises(ValueError):rules.parse_spec({**SPEC,key:v})
        with self.assertRaises(ValueError):rules.parse_spec({**SPEC,"restoreId":"a"*32,"serveJson":True})
        row={**self.panel.current,"responseRules":None}
        with self.assertRaises(b.BridgeError):rules.desired(row,{**SPEC,"preset":"standard"})
    def test_backup_before_patch_and_restore_from_archive(self):
        plan=rules.plan(self.panel,{**SPEC,"serveJson":True})
        self.assertFalse(self.panel.patch)
        result=rules.apply(self.panel,plan["planId"])
        self.assertEqual(result["status"],"ok")
        self.assertEqual(result["backupId"],"fixture")
        self.mock_backup.assert_called_once_with("backup.create",{})
        self.assertTrue(self.panel.current["serveJsonAtBaseSubscription"])
        self.assertEqual(len(rules.backups(self.panel.current)),1)
        restore=rules.plan(self.panel,{**SPEC,"restoreId":result["operationId"]})
        result2=rules.apply(self.panel,restore["planId"])
        self.assertEqual(result2["status"],"ok")
        self.assertFalse(self.panel.current["serveJsonAtBaseSubscription"])
    def test_stale_plan_refuses_without_backup_or_patch(self):
        plan=rules.plan(self.panel,{**SPEC,"serveJson":True})
        self.panel.current["hwidSettings"]["enabled"]=True
        with self.assertRaises(b.BridgeError):rules.apply(self.panel,plan["planId"])
        self.mock_backup.assert_not_called();self.assertFalse(self.panel.patch)
    def test_backup_failure_prevents_write(self):
        self.mock_backup.return_value={"status":"ok","pgRestoreList":False}
        plan=rules.plan(self.panel,{**SPEC,"serveJson":True})
        with self.assertRaises(b.BridgeError):rules.apply(self.panel,plan["planId"])
        self.assertFalse(self.panel.patch)
    def test_lost_patch_response_rolls_back(self):
        plan=rules.plan(self.panel,{**SPEC,"serveJson":True})
        self.panel.fail_once=True
        result=rules.apply(self.panel,plan["planId"])
        self.assertEqual(result["rollback"],"rolled_back");self.assertFalse(self.panel.current["serveJsonAtBaseSubscription"])
        self.assertEqual(len(self.panel.patch),2)
    def test_rollback_does_not_overwrite_concurrent_values(self):
        op="c"*32;path=rules.op_path(op)
        d={"id":op,"uuid":BASE["uuid"],"state":"applying",
           "before":{"hwidSettings":BASE["hwidSettings"]},
           "after":{"hwidSettings":{**BASE["hwidSettings"],"fallbackDeviceLimit":8}}}
        self.panel.current["hwidSettings"]["fallbackDeviceLimit"]=9
        b.write_state(path,d)
        self.assertFalse(rules.restore_operation(self.panel,path,d));self.assertEqual(d["state"],"rollback_failed")
        self.assertEqual(self.panel.current["hwidSettings"]["fallbackDeviceLimit"],9)
    def test_exact_cli_preset_parity(self):
        repo=Path(__file__).resolve().parents[1]
        script='unset LANG; source src/lang/ru.sh; DIR_REMNAWAVE=/opt/remnawave/; source src/modules/subscription_rules.sh; SRR_SETTINGS_JSON=\'{"responseRules":{"settings":{"disableSubscriptionAccessByPath":false}}}\'; srr_build_preset "$1"'
        for mode,expected in rules.PRESETS.items():
            raw=subprocess.check_output(["bash","-c",script,"fixture",mode],cwd=repo)
            self.assertEqual(json.loads(raw),expected)


FIXTURE=b"""services:
  remnawave:
    image: panel:latest
    volumes:
      - ./other:/other
  remnawave-subscription-page:
    image: template:latest
    container_name: remnawave-subscription-page
    environment:
      - TEST=fixture
    volumes:
      - ./index.html:/opt/app/frontend/index.html
      - ./something:/opt/something:ro
  db:
    image: postgres:latest
"""
STOCK=FIXTURE.replace(b"      - ./index.html:/opt/app/frontend/index.html\n",b"")
ORION=FIXTURE.replace(b"      - ./index.html:/opt/app/frontend/index.html\n",b"      - ./rwx-orion-index.html:/opt/app/frontend/index.html:ro\n")
override=b"""services:
  remnawave:
    volumes:
      - /run/remnawave-maintenance:/run/remnawave-maintenance:ro
"""


class PageTests(unittest.TestCase):
    def test_edit_only_own_index_volume(self):
        self.assertEqual(page.edit_compose(FIXTURE,remove=True,add=True,required=True),(ORION,1))
        self.assertEqual(page.edit_compose(ORION,remove=True,required=True),(STOCK,1))
        self.assertEqual(page.edit_compose(override,remove=True),(override,0))
    def test_switch_all_five_modes_preserves_unrelated_bind_mounts(self):
        raw=STOCK
        for mode in page.MANAGED_FILES:
            new,count=page.edit_compose(raw,remove=True,add=True,required=True,asset_name=page.MANAGED_FILES[mode])
            self.assertEqual(count,0 if raw==STOCK else 1)
            self.assertIn(("./"+page.MANAGED_FILES[mode]+":"+page.TARGET+":ro").encode(),new)
            self.assertIn(b"./something:/opt/something:ro",new)
            self.assertIn(b"./other:/other",new)
            raw=new
        restored,count=page.edit_compose(raw,remove=True,required=True)
        self.assertEqual(count,1);self.assertEqual(restored,STOCK)
        with self.assertRaises(b.BridgeError):page.edit_compose(STOCK,add=True,asset_name="../../etc/passwd")

    def test_generated_themes_digests_are_distinct(self):
        digests={page.asset_digest("orion")}
        for mode in page.themes.THEMES:
            data=page.asset(mode)
            self.assertIn(('data-rwx-theme="'+mode+'"').encode(),data)
            self.assertIn(b'id="rwx-layout-runtime"',data)
            self.assertIn(b'data:image/webp;base64,',data)
            self.assertNotIn(b'<script src=',data)
            self.assertEqual(page.sha(data),page.asset_digest(mode))
            self.assertNotIn(page.sha(data),digests);digests.add(page.sha(data))
        self.assertEqual(len(digests),4)
        with self.assertRaises(ValueError):page.asset("../etc")

    def test_create_and_remove_only_volume(self):
        raw=STOCK.replace(b"    volumes:\n      - ./something:/opt/something:ro\n",b"")
        with_asset,count=page.edit_compose(raw,add=True,required=True)
        self.assertEqual(count,0)
        self.assertEqual(page.edit_compose(with_asset,remove=True,required=True),(raw,1))
    def test_foreign_mount_and_duplicate_fail(self):
        for vols in ([{"target":"/opt/app/frontend"}],[{"target":page.TARGET},{"target":page.TARGET}]):
            with self.assertRaises(b.BridgeError):page.index_mount(vols)
        with self.assertRaises(b.BridgeError):page.edit_compose(FIXTURE.replace(b"services:\n",b"services:\t\n"),add=True)
    def test_verified_asset(self):
        data=page.asset()
        self.assertEqual(hashlib.sha256(data).hexdigest(),page.ASSET_SHA)
        self.assertNotIn(b'redirect_to=',data)
        self.assertNotIn(b'<script src=',data)
        self.assertIn(b"connect-src 'self'",data)
        self.assertIn(b'data-url=',data)
    @unittest.skipUnless(shutil.which("node"),"Node is unavailable on the host")
    def test_portable_ejs_renderer_does_not_require_installed_module(self):
        # The production subscription-page image bundles EJS rather than
        # shipping node_modules. This exact lockfile-pinned renderer is self contained.
        subprocess.run(["node","-"],input=page.render_script(page.asset()),check=True,timeout=10)
        self.assertNotIn(b"require('ejs')",page.render_script(page.asset()))
    def test_no_symlink_for_template(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d); file=root/"asset";file.write_text("test")
            link=root/"link";link.symlink_to(file)
            with self.assertRaises(b.BridgeError):page.safe_read(link)
    def test_semantic_diff_excludes_only_exact_index(self):
        left={"services":{page.SERVICE:{"image":"same","volumes":[{"target":page.TARGET},{"target":"/other"}]},"panel":{"image":"panel"}}}
        right=copy.deepcopy(left);right["services"][page.SERVICE]["volumes"][0]={"target":page.TARGET,"source":"fixture"}
        self.assertEqual(page.without_index(left),page.without_index(right))
        right["services"]["panel"]["image"]="other"
        self.assertNotEqual(page.without_index(left),page.without_index(right))
    def test_later_override_must_not_change_subscription_service_or_resources(self):
        old={"services":{page.SERVICE:{"image":"page","depends_on":{"remnawave":{"condition":"service_healthy"}}},"remnawave":{"image":"old"}},"networks":{"default":{"name":"net"}}}
        new=copy.deepcopy(old);new["services"]["remnawave"]={"image":"new","volumes":[{"source":"/run/socket","target":"/run/socket"}]}
        page.verify_later_override(old,new)
        new["services"][page.SERVICE]["depends_on"]={}
        with self.assertRaises(b.BridgeError):page.verify_later_override(old,new)
        new=copy.deepcopy(old);new["networks"]["default"]["name"]="other"
        with self.assertRaises(b.BridgeError):page.verify_later_override(old,new)
    def test_recreate_only_page_no_dependencies_pull_or_build(self):
        with patch.object(page,"run",side_effect=b.BridgeError("test")) as call:
            with self.assertRaises(b.BridgeError):
                page.recreate(Path("/opt/remnawave"),"remnawave",[Path("/opt/remnawave/docker-compose.yml")],"sha256:"+"a"*64,None,"standard")
            cmd=call.call_args.args[0]
            self.assertEqual(cmd[-1],page.SERVICE);self.assertIn("--no-deps",cmd)
            self.assertEqual(cmd[cmd.index("--pull")+1],"never");self.assertIn("--no-build",cmd)
            self.assertNotIn("down",cmd)
    def test_daemon_requires_confirmation(self):
        with tempfile.TemporaryDirectory() as d:
            daemon=ops_daemon.Ops(Path(d))
            for action in ("subscriptionpage.apply","subscriptionpage.recover","subscriptionrules.apply","subscriptionrules.recover"):
                self.assertEqual(daemon.submit(action,{}),{"ok":False,"error":"Confirmation required"})


if __name__=="__main__":unittest.main()
