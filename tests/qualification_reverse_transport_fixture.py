#!/usr/bin/env python3
"""Disposable fixture: actual candidate gate, dispatcher, queue and Unix socket.
Mutation dependencies are synthetic; separate V56 real-node proof covers them.
"""
import os,sys,threading,tempfile,json
from pathlib import Path
assert os.environ.get('GITHUB_ACTIONS')=='true' and os.environ.get('RUNNER_ENVIRONMENT')=='github-hosted'
assert os.geteuid()==0
root=Path(sys.argv[1])
sys.path.insert(0,str(root/'src/modules'));sys.path.insert(1,str(root/'tests'))
import ops_reverse_cascade as c, ops_daemon as d, ops_bridge as b
from ops_reverse_cascade_test import RemoteFixture
from ops_bridge_test import FakePanel
assert c.SUPPORTED==c.ACTIONS
assert c.ACTIONS<=d.SUPPORTED and c.ACTIONS<=d.ASYNC
assert all(d.DELEGATES[a] is c.dispatch_registered for a in c.ACTIONS)
assert {'tunnels.cascade.apply','tunnels.cascade.recover'}<=d.MUTATE
assert not any(a.startswith(('tunnels.direct.','tunnels.management.')) for a in d.SUPPORTED)
sock=Path('/run/remnawave-maintenance/ops.sock')
assert not sock.exists(); sock.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
with tempfile.TemporaryDirectory() as tmp:
 path=Path(tmp); panel=FakePanel(); remote=RemoteFixture(); old=panel.state()
 raw=c.dispatch
 b.wait_probe=lambda fn,msg,attempts=4:fn()
 def fixture(action,payload,*,experimental=False):
  assert experimental
  result=raw(action,payload,directory=path/'operations',panel_factory=lambda:panel,
             remote_factory=remote.factory,backup_create=lambda:{'status':'ok','pgRestoreList':True,'backup':{'id':'fixture'}},experimental=experimental)
  if action.endswith('.plan'):
   assert panel.state()==old and not remote.rules and not remote.services
  if action.endswith('.apply') and result.get('status')=='ok':
   assert panel.hs[result['hostUuid']]['isDisabled'] is False and panel.hs[result['hostUuid']]['isHidden'] is False
   assert len(panel.us)==1 and len(remote.rules)==2
   assert panel.hs[next(iter(old[2]))]==old[2][next(iter(old[2]))]
   print('ACTUAL_HOST_DISPATCH_APPLY_SYNTHETIC_STATE_VERIFIED',flush=True)
  return result
 c.dispatch=fixture
 ops=d.Ops(path/'state')
 with d.LocalServer(sock,ops) as server:
  sock.chmod(0o600); threading.Thread(target=ops.serve_worker,daemon=True).start()
  print('ACTUAL_CANDIDATE_HOST_GATE_SOCKET_READY',flush=True)
  server.serve_forever()
