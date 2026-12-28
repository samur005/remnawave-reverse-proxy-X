"""Read-only real Docker Compose config test using a disposable temp directory.
Never starts, stops, inspects, recreates or pulls any container/image.
Run on a host that has Docker Compose: python3 tests/ops_subscription_compose_live_config_test.py
"""
from pathlib import Path
import tempfile
import shutil
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"src/modules"))
import ops_subscription_page as p

BASE=b"""services:
  remnawave:
    image: test-panel:v1
    volumes:
      - ./panel:/panel
  remnawave-subscription-page:
    image: test-page:v1
    container_name: remnawave-subscription-page
    environment:
      - TEST_VALUE=test
    volumes:
      - ./other:/opt/other:ro
%s"""
MOUNT=b"      - ./index.html:/opt/app/frontend/index.html\n"
OVERRIDE=b"""services:
  remnawave:
    volumes:
      - ./panel-socket:/run/panel-socket:ro
"""


@unittest.skipUnless(shutil.which("docker"),"Docker Compose is not available in this test environment")
class ComposeConfigTests(unittest.TestCase):
    def test_exact_single_template_mutation_and_reverse(self):
        with tempfile.TemporaryDirectory(prefix="rwx-compose-fixture-") as d:
            root=Path(d); names=["docker-compose.yml","docker-compose.override.yml"]
            old={names[0]:(BASE%MOUNT,0o600),names[1]:(OVERRIDE,0o600)}
            for n,(raw,_) in old.items(): (root/n).write_bytes(raw)
            (root/"index.html").write_text("synthetic original")
            s={"root":d,"project":"rwx-subpage-fixture","files":names,"mode":"custom","mount":{"source":str(root/"index.html")}}
            config=p.compose_config(root,s["project"],[root/n for n in names])
            actual_run=p.run
            calls=[]
            def run(args,*a,**kw):
                calls.append(args)
                if args[:2]==["docker","exec"]:
                    # EJS compilation tested independently; explicitly no exec.
                    return b""
                self.assertEqual(args[:2],["docker","compose"])
                self.assertIn("config",args);self.assertNotIn("up",args)
                return actual_run(args,*a,**kw)
            with patch.object(p,"run",side_effect=run):
                changed=p.proposed(s,config,old,"orion")
            self.assertEqual(changed[names[1]],old[names[1]])
            self.assertIn((p.MANAGED+":"+p.TARGET+":ro").encode(),changed[names[0]][0])
            self.assertIn(b"./other:/opt/other:ro",changed[names[0]][0])
            for name,(raw,_) in changed.items():(root/name).write_bytes(raw)
            (root/p.MANAGED).write_bytes(p.asset())
            new=p.compose_config(root,s["project"],[root/n for n in names])
            self.assertEqual(p.without_index(config),p.without_index(new))
            self.assertEqual(p.index_mount(new["services"][p.SERVICE]["volumes"])["source"],str(root/p.MANAGED))
            s["mode"]="orion";s["mount"]={"source":str(root/p.MANAGED)}
            with patch.object(p,"run",side_effect=run):
                stock=p.proposed(s,new,changed,"standard")
            self.assertEqual(stock[names[0]][0],BASE%b"")
            self.assertEqual(stock[names[1]][0],OVERRIDE)
            self.assertTrue(all(c[:2] in (["docker","compose"],["docker","exec"]) for c in calls))


if __name__=="__main__":unittest.main()
