#!/usr/bin/env python3
"""Actual registered direct-cascade queue and socket, synthetic mutation dependencies.
The exact direct module data path was separately qualified on real RC6/Node-X.
"""
import os,sys,threading,tempfile
from pathlib import Path
assert os.environ.get('GITHUB_ACTIONS')=='true' and os.environ.get('RUNNER_ENVIRONMENT')=='github-hosted'
assert os.geteuid()==0
root=Path(sys.argv[1])
sys.path.insert(0,str(root/'src/modules'));sys.path.insert(1,str(root/'tests'))
import ops_direct_cascade as c, ops_reverse_cascade as r, ops_daemon as d, ops_bridge as b
from ops_direct_cascade_test import panel as fake_panel, Remote
assert c.SUPPORTED==c.ACTIONS and r.SUPPORTED==r.ACTIONS
assert c.ACTIONS<=d.SUPPORTED and c.ACTIONS<=d.ASYNC and r.ACTIONS<=d.SUPPORTED
assert all(d.DELEGATES[a] is c.dispatch_registered for a in c.ACTIONS)
assert {'tunnels.direct.apply','tunnels.direct.recover'}<=d.MUTATE
assert not any(a.startswith('tunnels.management.') for a in d.SUPPORTED)
sock=Path('/run/remnawave-maintenance/ops.sock')
assert not sock.exists();sock.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
with tempfile.TemporaryDirectory() as tmp:
 path=Path(tmp);panel=fake_panel();remote=Remote(panel);old=panel.state()
 raw=c.dispatch
 b.wait_probe=lambda fn,msg,attempts=4:fn()
 def fixture(action,payload,*,experimental=False):
  assert experimental
  result=raw(action,payload,directory=path/'operations',panel_factory=lambda:panel,
             remote_factory=remote.factory,backup_create=lambda:{'status':'ok','pgRestoreList':True,'backup':{'id':'fixture'}},experimental=experimental)
  if action.endswith('.plan'):
   assert panel.state()==old and not remote.rules
  if action.endswith('.apply') and result.get('status')=='ok':
   assert panel.hs[result['hostUuid']]['isDisabled'] is False and panel.hs[result['hostUuid']]['isHidden'] is False
   assert len(panel.us)==1 and len(remote.rules)==2
   assert remote.probes==['direct','client','ordinary_hidden','direct','ordinary_published']
   assert len(set(remote.member_credentials))==1
   assert all(panel.hs[k]==v for k,v in old[2].items())
   print('ACTUAL_DIRECT_HOST_DISPATCH_ORDINARY_HIDDEN_PUBLISHED_SAME_CREDENTIAL_CLEANUP_OK',flush=True)
  return result
 c.dispatch=fixture
 ops=d.Ops(path/'state')
 with d.LocalServer(sock,ops) as server:
  sock.chmod(0o600);threading.Thread(target=ops.serve_worker,daemon=True).start()
  print('ACTUAL_REGISTERED_DIRECT_HOST_GATE_SOCKET_READY',flush=True)
  server.serve_forever()
