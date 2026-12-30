import json,os,signal,socket,sys,threading,time
from pathlib import Path
root=Path(sys.argv[1])
sys.path.insert(0,str(root/'host'))
import ops_daemon as d
import ops_netbird_setup as n
assert os.geteuid()==0, "mapped root required for exact ownership checks"
assert os.readlink('/proc/self/ns/net')!=os.environ['RWX_OUTER_NETNS'], 'separate network namespace required'
interfaces={line.split(':',1)[0].strip() for line in Path('/proc/net/dev').read_text().splitlines()[2:] if ':' in line}
assert interfaces=={'lo'}, 'no external interface permitted'
os.umask(0o077)
assert n.JOIN_RELEASE_VERIFIED is False
assert n.FIXED_ORIGIN_JOIN_RELEASE_VERIFIED is False
assert n.fixed_runtime.CLIENT_ARTIFACT_RELEASE_VERIFIED is False
state=root/'run'
state.mkdir(mode=0o700,exist_ok=True)
n.STATE_DIR=state/'netbird-setup'
n.nb.RR_DIR=state/'rr'
n.nb.RR_DIR.mkdir(mode=0o700)
origin='https://mesh.example.net'; pin='8.8.4.4'
fixed_read=n._fixed_target_origin_script(origin,pin)
class LocalFixture:
    def __init__(self):self.reads=0;self.dns=0;self.mutations=0
    def run(self,script,timeout=30):
        if script==n._INSPECT:
            self.reads+=1
            return json.dumps({'architecture':'amd64','installed':False,'version':None,
                'managementConnected':False,'signalConnected':False,'managementUrl':None,
                'overlayAddress':None,'routeHash':'a'*64,'dnsHash':'b'*64,'owned':False,
                'stale':False,'conflictingClient':False,'tun':True,'requirements':True})
        if script==fixed_read:
            self.dns+=1
            return 'FIXED_ORIGIN_TARGET_PIN_OK'
        self.mutations+=1
        raise AssertionError('unexpected fixture host mutation')
target=LocalFixture()
n.Local=lambda:target
n.b.Panel=lambda:object()
n.nb._status=lambda:{'nodes':[]}
def fixture_dns(host,port,*args,**kwargs):
    if host!='mesh.example.net' or port!=443: raise AssertionError('unexpected DNS outside fixture')
    return [(socket.AF_INET,socket.SOCK_STREAM,6,'',(pin,443))]
n.socket.getaddrinfo=fixture_dns
ops=d.Ops(state/'ops')
sock=state/'daemon.sock'
with d.LocalServer(sock,ops) as srv:
    sock.chmod(0o600)
    worker=threading.Thread(target=ops.serve_worker,daemon=True);worker.start()
    server=threading.Thread(target=srv.serve_forever,daemon=True);server.start()
    (state/'daemon-ready').touch()
    deadline=time.monotonic()+90
    while not (state/'stop').exists() and time.monotonic()<deadline:time.sleep(.03)
    srv.shutdown();server.join(5)
assert (state/'stop').exists(), 'test driver did not terminate normally'
assert target.mutations==0
assert target.reads>=2 and target.dns>=1
assert n.JOIN_RELEASE_VERIFIED is False and n.FIXED_ORIGIN_JOIN_RELEASE_VERIFIED is False and n.fixed_runtime.CLIENT_ARTIFACT_RELEASE_VERIFIED is False
plans=list(n.STATE_DIR.glob('*.json'))
assert len(plans)==1
p=json.loads(plans[0].read_text())
assert p['state']=='planned' and p['spec']['join'] is True and p['spec']['fixedOriginIp']==pin
assert 'setupKeys' not in p and not p['results']
assert all('setupKeys' not in json.dumps(v) for v in ops.jobs.values())
print('DAEMON_EXACT_GATES_FALSE_NO_MUTATION_PASS')
print('DAEMON_MAPPED_ROOT_PRIVATE_UDS_AND_ISOLATED_NETWORK_PASS')
