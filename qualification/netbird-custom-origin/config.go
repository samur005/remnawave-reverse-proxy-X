package rwxorigin

import (
    "errors"
    "google.golang.org/protobuf/proto"
    mgm "github.com/netbirdio/netbird/shared/management/proto"
)

func (p Policy) ValidateRelayURLs(urls []string) error {
    if len(urls)==0 {return errors.New("fixed relay required")}
    for _,u:=range urls {if e:=p.CheckRelay(u,"");e!=nil{return e}}
    return nil
}
func (p Policy) ValidateConfig(cfg *mgm.NetbirdConfig, initial bool)error {
    if cfg==nil {if initial{return errors.New("missing initial control config")};return nil}
    if len(cfg.GetStuns())!=0 || len(cfg.GetTurns())!=0 {return errors.New("STUN/TURN unsupported in fixed TLS-WebSocket relay mode")}
    if flow:=cfg.GetFlow();flow!=nil && (flow.GetEnabled() || flow.GetUrl()!=""){return errors.New("flow endpoints unsupported")}
    if cfg.GetMetrics().GetEnabled(){return errors.New("management metrics unsupported")}
    signal:=cfg.GetSignal()
    if signal==nil {if initial{return errors.New("missing initial signal endpoint")}} else {
        if err:=p.CheckGRPC(signal.GetUri(),signal.GetProtocol()==mgm.HostConfig_HTTPS);err!=nil{return err}
    }
    relay:=cfg.GetRelay()
    if relay==nil {if initial{return errors.New("missing initial relay endpoint")}} else {
        if err:=p.ValidateRelayURLs(relay.GetUrls());err!=nil{return err}
    }
    return nil
}

 // SanitizeConfig recognizes only the stock local STUN advertisement on the
 // already approved host:3478, then removes it before any engine/relay dial.
 // Force-relay never consumes a STUN/TURN endpoint in this narrow mode.
func (p Policy) SanitizeConfig(cfg *mgm.NetbirdConfig, initial bool)(*mgm.NetbirdConfig,error){
    if cfg==nil {return nil,p.ValidateConfig(nil,initial)}
    c:=proto.Clone(cfg).(*mgm.NetbirdConfig)
    for _,s:=range c.GetStuns(){
        if s==nil || s.GetUri()!="stun:"+p.Host()+":3478" || s.GetProtocol()!=mgm.HostConfig_UDP {
            return nil,errors.New("foreign STUN endpoint unsupported")
        }
    }
    c.Stuns=nil
    if err:=p.ValidateConfig(c,initial);err!=nil{return nil,err}
    return c,nil
}
