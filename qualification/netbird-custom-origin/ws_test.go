//go:build rwx_origin_lab
package ws
import (
    "context"
    "crypto/tls"
    "net"
    "net/http"
    "sync/atomic"
    "testing"
    "time"
    "github.com/coder/websocket"
    "github.com/netbirdio/netbird/shared/rwxorigin"
)
func TestRWXFixedActualTLSWebSocketRelay(t *testing.T){
    mk:=rwxorigin.LabTLS(t)
    var redirect atomic.Bool
    var accepted atomic.Int32
    handler:=http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
        if r.URL.Path!="/relay" || (r.Host!=rwxorigin.LabHost && r.Host!=rwxorigin.LabHost+":443") || r.TLS==nil || r.TLS.ServerName!=rwxorigin.LabHost {http.Error(w,"wrong endpoint",400);return}
        if redirect.Load(){http.Redirect(w,r,"https://wrong.example.net/relay",http.StatusTemporaryRedirect);return}
        c,e:=websocket.Accept(w,r,nil);if e!=nil{return}
        accepted.Add(1);defer c.Close(websocket.StatusNormalClosure,"")
        for {if _,_,e:=c.Read(r.Context());e!=nil{return}}
    })
    l,e:=net.Listen("tcp4",rwxorigin.LabIP+":443");if e!=nil{t.Fatal(e)}
    srv:=&http.Server{Handler:handler};go srv.Serve(tls.NewListener(l,mk(rwxorigin.LabHost)));defer srv.Close()
    d:=Dialer{}
    ctx,cancel:=context.WithTimeout(context.Background(),3*time.Second)
    conn,e:=d.Dial(ctx,"rels://"+rwxorigin.LabHost+":443","");if e!=nil{cancel();t.Fatal(e)}
    conn.Close();cancel()
    if accepted.Load()!=1{t.Fatal("TLS relay wasn't authenticated")}
    for _,u:=range []string{"rel://"+rwxorigin.LabHost+":443","rels://wrong.example.net:443","rels://"+rwxorigin.LabIP+":443","rels://"+rwxorigin.LabHost+":444"} {
        ctx,cancel:=context.WithTimeout(context.Background(),time.Second);conn,e:=d.Dial(ctx,u,"");cancel()
        if e==nil{conn.Close();t.Fatal("accepted unauthorized relay URL")}
    }
    redirect.Store(true)
    ctx,cancel=context.WithTimeout(context.Background(),time.Second);defer cancel()
    conn,e=d.Dial(ctx,"rels://"+rwxorigin.LabHost+":443","")
    if e==nil{conn.Close();t.Fatal("accepted relay redirect")}
    srv.Close()
    l2,e:=net.Listen("tcp4",rwxorigin.LabIP+":443");if e!=nil{t.Fatal(e)}
    wrong:=&http.Server{Handler:handler};go wrong.Serve(tls.NewListener(l2,mk("wrong.example.net")));defer wrong.Close()
    ctx2,cancel2:=context.WithTimeout(context.Background(),time.Second);defer cancel2()
    conn,e=d.Dial(ctx2,"rels://"+rwxorigin.LabHost+":443","")
    if e==nil{conn.Close();t.Fatal("accepted wrong relay TLS identity")}
    t.Log("ACTUAL_PINNED_TLS_WEBSOCKET_RELAY_HANDSHAKE_PROOF_PASS")
}
