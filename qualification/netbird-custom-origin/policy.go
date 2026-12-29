package rwxorigin

// Dedicated proof build only. This package is not part of stock NetBird or
// Remnawave production installation. No implicit fallback to DNS or stock dialing.
import (
    "context"
    "crypto/tls"
    "crypto/x509"
    "errors"
    "net"
    "net/netip"
    "net/url"
    "os"
    "regexp"
    "strings"
)

type Policy struct { host string; ip netip.Addr }
var dnsName = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$`)
var forbidden = []netip.Prefix{
    netip.MustParsePrefix("0.0.0.0/8"),netip.MustParsePrefix("10.0.0.0/8"),netip.MustParsePrefix("100.64.0.0/10"),
    netip.MustParsePrefix("127.0.0.0/8"),netip.MustParsePrefix("169.254.0.0/16"),netip.MustParsePrefix("172.16.0.0/12"),
    netip.MustParsePrefix("192.0.0.0/24"),netip.MustParsePrefix("192.0.2.0/24"),netip.MustParsePrefix("192.168.0.0/16"),
    netip.MustParsePrefix("192.88.99.0/24"),netip.MustParsePrefix("198.18.0.0/15"),netip.MustParsePrefix("198.51.100.0/24"),
    netip.MustParsePrefix("203.0.113.0/24"),netip.MustParsePrefix("224.0.0.0/4"),netip.MustParsePrefix("240.0.0.0/4"),
}

func FromEnvironment() (Policy,error) { return New(os.Getenv("RWX_NB_FIXED_HOST"),os.Getenv("RWX_NB_FIXED_IP")) }
func New(host, literal string) (Policy,error) {
    ip,err:=netip.ParseAddr(literal)
    if err!=nil || !ip.Is4() || !ip.IsGlobalUnicast() || ip.String()!=literal || len(host)>253 || !dnsName.MatchString(host) || strings.ContainsAny(host,"\r\n") {
        return Policy{},errors.New("fixed origin missing or invalid")
    }
    last:=host[strings.LastIndexByte(host,'.')+1:]
    if !strings.ContainsAny(last,"abcdefghijklmnopqrstuvwxyz") {return Policy{},errors.New("fixed host must be a DNS name")}
    for _,suffix:=range []string{".local",".localhost",".internal",".invalid",".test",".example",".onion",".netbird.io"} {
        if strings.HasSuffix(host,suffix) {return Policy{},errors.New("fixed origin not approved")}
    }
    if host=="netbird.io" {return Policy{},errors.New("cloud origin unsupported")}
    for _,p:=range forbidden {if p.Contains(ip){return Policy{},errors.New("fixed IP must be public IPv4")}}
    return Policy{host:host,ip:ip},nil
}
func (p Policy) Host() string {return p.host}
func (p Policy) Authority() string {return net.JoinHostPort(p.host,"443")}
func (p Policy) PinnedAuthority() string {return net.JoinHostPort(p.ip.String(),"443")}
func (p Policy) CheckGRPC(addr string, secure bool)error {
    if !secure || addr!=p.Authority(){return errors.New("unapproved or insecure control endpoint")}
    return nil
}
func (p Policy) CheckRelay(raw, serverName string)error {
    u,err:=url.Parse(raw)
    if err!=nil || u.Scheme!="rels" || u.User!=nil || u.RawQuery!="" || u.Fragment!="" || (u.Path!="" && u.Path!="/relay") || u.RawPath!="" {return errors.New("unapproved or insecure relay URL")}
    host:=u.Hostname();port:=u.Port()
    if port!="" && port!="443" {return errors.New("unapproved relay port")}
    if host==p.host && (serverName=="" || serverName==p.host) && (u.Host==p.host || u.Host==p.Authority()) {return nil}
    if serverName==p.host && host==p.ip.String() && (u.Host==host || u.Host==p.PinnedAuthority()) {return nil}
    return errors.New("unapproved relay origin")
}
func (p Policy) DialContext(ctx context.Context, network, addr string)(net.Conn,error) {
    if (network!="tcp" && network!="tcp4") || (addr!=p.Authority() && addr!=p.PinnedAuthority()) {return nil,errors.New("unapproved control dial")}
    // No DNS lookup, no socket-mark hook for the fixed public control route.
    // A separate per-daemon egress policy and preserved route must still qualify.
    var d net.Dialer
    return d.DialContext(ctx,"tcp4",p.PinnedAuthority())
}
func (p Policy) TLS(roots *x509.CertPool)*tls.Config {
    return &tls.Config{RootCAs:roots,ServerName:p.host,MinVersion:tls.VersionTLS12}
}
func FixedModeEnabled()bool{return true}
