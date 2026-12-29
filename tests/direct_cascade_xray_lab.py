"""Local-only real 2-hop Xray data path. Uses ephemeral local TLS/HTTP targets;
production builds keep public node IPv4 checks and actual remote UFW probes.
"""
import copy,json,os,socket,ssl,socketserver,subprocess,tempfile,time,threading,uuid,sys
from pathlib import Path
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'src/modules'))
import ops_direct_cascade as d
from ops_direct_cascade_test import panel,SPEC,EP,XP,U
XRAY=Path(os.environ['RWX_LAB_XRAY']).resolve(); ASSET=str(Path(os.environ['RWX_LAB_ASSETS']).resolve()); env={**os.environ,'XRAY_LOCATION_ASSET':ASSET}
def pair():return d.parse_keypair(subprocess.check_output([str(XRAY),'x25519'],text=True))
def free():
    with socket.socket() as s:s.bind(('127.0.0.1',0));return s.getsockname()[1]
class ProofSink(socketserver.BaseRequestHandler):
    def handle(self):
        s=self.request;s.settimeout(8)
        def read(n):
            value=b''
            while len(value)<n:
                chunk=s.recv(n-len(value))
                if not chunk:raise EOFError
                value+=chunk
            return value
        try:
            h=read(2);read(h[1]);s.sendall(b'\x05\x00');h=read(4)
            if h[3]==1:read(4)
            elif h[3]==3:read(read(1)[0])
            elif h[3]==4:read(16)
            read(2);s.sendall(b'\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00')
            buf=b''
            while b'\r\n\r\n' not in buf:buf+=read(1)
            body=self.server.proof;s.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: '+str(len(body)).encode()+b'\r\nConnection: close\r\n\r\n'+body)
        except (OSError,EOFError):pass
class Sink(socketserver.ThreadingTCPServer):
    daemon_threads=True
    allow_reuse_address=True
    def __init__(self,body):super().__init__(('127.0.0.1',0),ProofSink);self.proof=body
with tempfile.TemporaryDirectory() as tmp:
    td=Path(tmp); procs=[]; tls_port=free(); tls_exit_port=free(); exit_port=free(); entry_port=free(); socks_port=free()
    endpoint=Sink(b'DIRECT-CASCADE-EGRESS-PROOF'); wrong=Sink(b'WRONG-EGRESS');
    for srv in (endpoint,wrong):threading.Thread(target=srv.serve_forever,daemon=True).start()
    try:
        subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-sha256','-nodes','-keyout',str(td/'key.pem'),'-out',str(td/'cert.pem'),'-days','1','-subj','/CN=test.example.com','-addext','subjectAltName=DNS:test.example.com'],check=True,capture_output=True)
        for port in (tls_port,tls_exit_port):
            tls=subprocess.Popen(['openssl','s_server','-accept',f'127.0.0.1:{port}','-cert',str(td/'cert.pem'),'-key',str(td/'key.pem'),'-tls1_3','-alpn','h2,http/1.1','-www'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL);procs.append(tls)
        p=pair();q=pair(); panel_=panel()
        for pid,key,port in [(EP,p,tls_port),(XP,q,tls_exit_port)]:
            rt=panel_.ps[pid]['config']['inbounds'][0]['streamSettings']['realitySettings'];rt.update(privateKey=key[0],serverNames=['test.example.com'],target=f'127.0.0.1:{port}',shortIds=['0123456789abcdef'])
        spec={**SPEC,'clientPort':entry_port,'bridgePort':exit_port};snap=d.snapshot(panel_,spec);names=d.direct_names('d'*32);service=U(99);client=U(98)
        x=d.build_exit_config(snap,spec,names,q[0],'1234567890abcdef');e=d.build_entry_config(snap,spec,names,service,q[1],'1234567890abcdef')
        # Fixture only: use localhost transport, and a redirect sink to avoid any external traffic.
        for cfg,user in [(x,service),(e,client)]:
            cfg['inbounds']=cfg['inbounds'][-1:];cfg['inbounds'][0]['listen']='127.0.0.1';cfg['inbounds'][0]['settings']['clients']=[{'id':user,'flow':'xtls-rprx-vision'}];cfg['log']={'loglevel':'debug'}
        for cfg,srv in [(x,endpoint),(e,wrong)]:
            cfg['outbounds'][0]={'tag':'DIRECT','protocol':'socks','settings':{'servers':[{'address':'127.0.0.1','port':srv.server_address[1]}]}}
        e['outbounds'][-1]['settings']['vnext'][0]['address']='127.0.0.1'
        c={'log':{'loglevel':'debug'},'inbounds':[{'tag':'socks','listen':'127.0.0.1','port':socks_port,'protocol':'socks','settings':{'auth':'noauth'}}], 'outbounds':[{'tag':'proxy','protocol':'vless','settings':{'vnext':[{'address':'127.0.0.1','port':entry_port,'users':[{'id':client,'encryption':'none','flow':'xtls-rprx-vision'}]}]},'streamSettings':{'network':'tcp','security':'reality','realitySettings':{'serverName':'test.example.com','publicKey':p[1],'shortId':'0123456789abcdef','fingerprint':'chrome','spiderX':'/'}}}]}
        for label,cfg in [('exit',x),('entry',e),('client',c)]:
            path=td/(label+'.json');path.write_text(json.dumps(cfg));chk=subprocess.run([str(XRAY),'run','-test','-config',str(path)],env=env,capture_output=True,text=True)
            if chk.returncode:raise AssertionError(label+' '+chk.stdout+chk.stderr)
            print(label+' configuration OK',flush=True)
            out=open(td/(label+'.log'),'w'); proc=subprocess.Popen([str(XRAY),'run','-config',str(path)],env=env,stdout=out,stderr=subprocess.STDOUT);procs.append(proc)
        time.sleep(2)
        args=['curl','-fsS','--connect-timeout','4','--max-time','30','--socks5-hostname',f'127.0.0.1:{socks_port}','http://8.8.8.8/']
        z=subprocess.run(args,capture_output=True,text=True);assert z.returncode==0 and z.stdout=='DIRECT-CASCADE-EGRESS-PROOF',(z.returncode,z.stderr)
        print('Actual local client -> entry -> exit REALITY VLESS egress OK',flush=True)
        procs[2].terminate();procs[2].wait(timeout=5);time.sleep(.4)
        z=subprocess.run(args,capture_output=True,text=True);assert z.returncode!=0,'Unexpected direct fallback'
        print('Exit loss blocks route (no unintended direct fallback)',flush=True)
    except Exception:
        for label in ('exit','entry','client'):
            path=td/(label+'.log')
            if path.exists():print(label, path.read_text()[-2500:])
        raise
    finally:
        for proc in reversed(procs):
            if proc.poll() is None:proc.terminate()
            try:proc.wait(timeout=3)
            except subprocess.TimeoutExpired:proc.kill();proc.wait()
        endpoint.shutdown();wrong.shutdown()
