//go:build rwx_origin_lab
package rwxorigin
import (
    "testing"
    mgm "github.com/netbirdio/netbird/shared/management/proto"
)
func TestRWXFixedPolicy(t *testing.T){
    p,e:=New(LabHost,LabIP);if e!=nil{t.Fatal(e)}
    for _,ip:=range []string{"10.0.0.1","127.0.0.1","192.0.2.1","169.254.169.254","100.64.0.1","::ffff:8.8.4.4","224.0.0.1","8.8.4.4/24"} {if _,e:=New(LabHost,ip);e==nil{t.Fatalf("accepted forbidden address %s",ip)}}
    for _,host:=range []string{"api.netbird.io","foo.local","https://mesh.example.net","mesh.example.net:443","mesh.example.net\n","mesh..example.net"} {if _,e:=New(host,LabIP);e==nil{t.Fatalf("accepted forbidden host %q",host)}}
    if e:=p.CheckGRPC(p.Authority(),true);e!=nil{t.Fatal(e)}
    for _,addr:=range []string{"wrong.example.net:443",p.Host()+":444",p.PinnedAuthority(),"127.0.0.1:443"} {if e:=p.CheckGRPC(addr,true);e==nil{t.Fatal("accepted wrong gRPC address")}}
    if e:=p.CheckGRPC(p.Authority(),false);e==nil{t.Fatal("accepted insecure grpc")}
    if e:=p.CheckRelay("rels://"+p.Authority(),"");e!=nil{t.Fatal(e)}
    if e:=p.CheckRelay("rels://"+p.PinnedAuthority(),p.Host());e!=nil{t.Fatal(e)}
    for _,u:=range []string{"rel://"+p.Authority(),"rels://wrong.example.net:443","rels://"+p.Host()+":444","rels://"+p.PinnedAuthority(),"rels://"+p.Host()+"/other","rels://"+p.Host()+"?x=1","rels://user@"+p.Host()} {if e:=p.CheckRelay(u,"");e==nil{t.Fatalf("accepted wrong relay %s",u)}}
    valid:=func()*mgm.NetbirdConfig{return &mgm.NetbirdConfig{Signal:&mgm.HostConfig{Uri:p.Authority(),Protocol:mgm.HostConfig_HTTPS},Relay:&mgm.RelayConfig{Urls:[]string{"rels://"+p.Authority()}}}}
    if e:=p.ValidateConfig(valid(),true);e!=nil{t.Fatal(e)}
    if e:=p.ValidateConfig(nil,true);e==nil{t.Fatal("accepted absent initial config")}
    c:=valid();c.Signal.Protocol=mgm.HostConfig_HTTP;if e:=p.ValidateConfig(c,true);e==nil{t.Fatal("accepted insecure signal")}
    c=valid();c.Relay.Urls=append(c.Relay.Urls,"rels://169.254.169.254:443");if e:=p.ValidateConfig(c,false);e==nil{t.Fatal("accepted malicious relay update")}
    c=valid();c.Stuns=[]*mgm.HostConfig{{Uri:"stun:169.254.169.254:3478"}};if e:=p.ValidateConfig(c,true);e==nil{t.Fatal("accepted STUN")}
    c=valid();c.Stuns=[]*mgm.HostConfig{{Uri:"stun:"+p.Host()+":3478",Protocol:mgm.HostConfig_UDP}};safe,e:=p.SanitizeConfig(c,true);if e!=nil||len(safe.GetStuns())!=0||len(c.GetStuns())!=1{t.Fatal("stock local STUN was not safely stripped",e)}
    c=valid();c.Stuns=[]*mgm.HostConfig{{Uri:"stun:169.254.169.254:3478"}};if _,e:=p.SanitizeConfig(c,false);e==nil{t.Fatal("accepted foreign STUN in sanitizer")}
    c=valid();c.Turns=[]*mgm.ProtectedHostConfig{{HostConfig:&mgm.HostConfig{Uri:"turn:127.0.0.1"}}};if e:=p.ValidateConfig(c,false);e==nil{t.Fatal("accepted TURN update")}
    c=valid();c.Flow=&mgm.FlowConfig{Url:"https://127.0.0.1",Enabled:true};if e:=p.ValidateConfig(c,false);e==nil{t.Fatal("accepted flow endpoint")}
    c=valid();c.Metrics=&mgm.MetricsConfig{Enabled:true};if e:=p.ValidateConfig(c,false);e==nil{t.Fatal("accepted telemetry")}
}
