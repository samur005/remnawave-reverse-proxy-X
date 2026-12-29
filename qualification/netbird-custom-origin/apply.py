"""Apply dedicated proof patch to exact upstream NetBird checkout only."""
from pathlib import Path
import shutil,subprocess,sys

ROOT=Path(sys.argv[1]); HERE=Path(__file__).resolve().parent
PIN='dbbf6a730b75af45b6b62b0805b5ed6b14f14048'
assert subprocess.check_output(['git','-C',str(ROOT),'rev-parse','HEAD'],text=True).strip()==PIN
def patch(path,old,new):
    f=ROOT/path
    s=f.read_text()
    assert s.count(old)==1,(path,old[:100],s.count(old))
    f.write_text(s.replace(old,new))
def install(name,path):
    f=ROOT/path;f.parent.mkdir(parents=True,exist_ok=True);assert not f.exists(),path
    shutil.copyfile(HERE/name,f)
install('policy.go','shared/rwxorigin/policy.go')
install('config.go','shared/rwxorigin/config.go')
install('labfixture.go','shared/rwxorigin/labfixture.go')
install('policy_test.go','shared/rwxorigin/policy_test.go')
install('grpc_test.go','client/grpc/rwx_origin_lab_test.go')
install('ws_test.go','shared/relay/client/dialer/ws/rwx_origin_lab_test.go')
p='client/grpc/dialer_generic.go'
patch(p,'\t"fmt"\n','');patch(p,'\t"os"\n','');patch(p,'\t"runtime"\n','');patch(p,'\tlog "github.com/sirupsen/logrus"\n','')
patch(p,'\tnbnet "github.com/netbirdio/netbird/client/net"','\t"github.com/netbirdio/netbird/shared/rwxorigin"')
f=ROOT/p;s=f.read_text();idx=s.index('func dialContext(')
assert s.count('func dialContext(')==1
f.write_text(s[:idx]+'''func dialContext(ctx context.Context, addr string) (net.Conn, error) {
    p, err := rwxorigin.FromEnvironment()
    if err != nil { return nil, err }
    if err := p.CheckGRPC(addr,true); err != nil { return nil, err }
    return p.DialContext(ctx,"tcp",addr)
}
''')
p='client/grpc/dialer.go'
patch(p,'\t"crypto/tls"\n','')
patch(p,'\tlog "github.com/sirupsen/logrus"\n','')
patch(p,'\t"google.golang.org/grpc/credentials/insecure"\n','')
patch(p,'\t"github.com/netbirdio/netbird/util/embeddedroots"','\t"github.com/netbirdio/netbird/util/embeddedroots"\n\t"github.com/netbirdio/netbird/shared/rwxorigin"')
start='\ttransportOption := grpc.WithTransportCredentials(insecure.NewCredentials())'
end='\n\tconnCtx, cancel := context.WithTimeout(ctx, 30*time.Second)'
f=ROOT/p;s=f.read_text();i=s.index(start);j=s.index(end,i)
s=s[:i]+'''    p, err := rwxorigin.FromEnvironment()
    if err != nil { return nil, err }
    if runtime.GOOS != "linux" || (component != "/management" && component != "/signal") {
        return nil, fmt.Errorf("fixed origin control component unsupported")
    }
    if err := p.CheckGRPC(addr,tlsEnabled); err != nil { return nil,err }
    certPool, err := x509.SystemCertPool()
    if err != nil || certPool == nil { certPool = embeddedroots.Get() }
    transportOption := grpc.WithTransportCredentials(credentials.NewTLS(p.TLS(certPool)))
'''+s[j:];f.write_text(s)
patch(p,'\topts = append(opts, extraOpts...)\n\n\tconn, err := grpc.DialContext(connCtx, addr, opts...)','\topts = append(opts, extraOpts...)\n\topts = append(opts, transportOption, grpc.WithAuthority(p.Host()))\n\n\tconn, err := grpc.DialContext(connCtx, "passthrough:///"+p.Authority(), opts...)')
p='shared/relay/client/dialer/ws/ws.go'
patch(p,'\tnbnet "github.com/netbirdio/netbird/client/net"','\t"github.com/netbirdio/netbird/shared/rwxorigin"')
patch(p,'\twsURL, err := prepareURL(address)','''    p,err:=rwxorigin.FromEnvironment()
    if err!=nil{return nil,err}
    if err:=p.CheckRelay(address,serverName);err!=nil{return nil,err}
    address="rels://"+p.Authority()
    serverName=p.Host()
    wsURL, err := prepareURL(address)''')
patch(p,'\topts := createDialOptions(serverName, host, &underlying)','\topts := createDialOptions(serverName, host, &underlying)\n\topts.HTTPClient = httpClientNbDialer(serverName, &underlying)')
patch(p,'\tcustomDialer := nbnet.NewDialer()','\tp, policyErr := rwxorigin.FromEnvironment()')
patch(p,'\t\tRootCAs:    certPool,\n\t\tServerName: serverName,','\t\tRootCAs:    certPool,\n\t\tServerName: serverName,\n\t\tMinVersion: tls.VersionTLS12,')
patch(p,'\t\t\tc, err := customDialer.DialContext(ctx, network, addr)','\t\t\tif policyErr != nil { return nil, policyErr }\n\t\t\tif serverName!=p.Host(){return nil, errors.New("unapproved relay TLS identity")}\n\t\t\tc, err := p.DialContext(ctx, network, addr)')
patch(p,'\t\tTransport: customTransport,','\t\tTransport: customTransport,\n\t\tCheckRedirect: func(_ *http.Request,_ []*http.Request) error { return errors.New("relay redirects prohibited") },')
p='shared/relay/client/dialer/quic/quic.go'
patch(p,'\tnbnet "github.com/netbirdio/netbird/client/net"','\tnbnet "github.com/netbirdio/netbird/client/net"\n\t"github.com/netbirdio/netbird/shared/rwxorigin"')
patch(p,'\tquicURL, err := prepareURL(address)','''    if rwxorigin.FixedModeEnabled() {
        if _,err:=rwxorigin.FromEnvironment();err!=nil{return nil,err}
        return nil,errors.New("fixed origin mode uses authenticated TLS WebSocket relay only")
    }
    quicURL, err := prepareURL(address)''')
p='client/internal/connect.go'
patch(p,'import (','import (\n\t"github.com/netbirdio/netbird/shared/rwxorigin"')
patch(p,'\t\tlog.Debugf("connecting to the Management service %s", c.config.ManagementURL.Host)','''        p,err:=rwxorigin.FromEnvironment()
        if err!=nil{return wrapErr(err)}
        if !c.config.ForceRelayInEffect() || !c.config.DisableDNS || !c.config.DisableClientRoutes || !c.config.DisableServerRoutes || util.ReturnBoolWithDefaultFalse(c.config.RemoteJobsAllowed) {
            return wrapErr(fmt.Errorf("fixed origin mode requires force relay, disabled DNS/routes and remote jobs"))
        }
        log.Debugf("connecting to the Management service %s", c.config.ManagementURL.Host)''')
patch(p,'\t\tc.clientMetrics.RecordLoginDuration(engineCtx, time.Since(loginStarted), true)','\t\tsafeCfg,err:=p.SanitizeConfig(loginResp.GetNetbirdConfig(),true);if err!=nil{return wrapErr(err)}\n\t\tloginResp.NetbirdConfig=safeCfg\n\t\tc.clientMetrics.RecordLoginDuration(engineCtx, time.Since(loginStarted), true)')
patch(p,'\t\t\trelayURLs = override','\t\t\tif err:=p.ValidateRelayURLs(override);err!=nil{return wrapErr(err)}\n\t\t\trelayURLs = override')
p='client/internal/engine.go'
patch(p,'import (','import (\n\t"github.com/netbirdio/netbird/shared/rwxorigin"')
patch(p,'\t// Before the steps that can fail, so a bad TURN or flow entry does not keep a stale token.','\tpolicy, err:=rwxorigin.FromEnvironment()\n\tif err!=nil{return err}\n\tsafeCfg,err:=policy.SanitizeConfig(wCfg,false);if err!=nil{return err}\n\twCfg=safeCfg\n\t// Before the steps that can fail, so a bad TURN or flow entry does not keep a stale token.')
patch(p,'\t\t\turls = override','\t\t\tpolicy,err:=rwxorigin.FromEnvironment();if err!=nil{return err}\n\t\t\tif err:=policy.ValidateRelayURLs(override);err!=nil{return err}\n\t\t\turls = override')
files=subprocess.check_output(['git','-C',str(ROOT),'diff','--name-only'],text=True).splitlines()
assert set(files)=={'client/grpc/dialer.go','client/grpc/dialer_generic.go','client/internal/connect.go','client/internal/engine.go','shared/relay/client/dialer/quic/quic.go','shared/relay/client/dialer/ws/ws.go'},files
print("EXACT_UPSTREAM_PATCH_APPLIED",PIN,len(files))
