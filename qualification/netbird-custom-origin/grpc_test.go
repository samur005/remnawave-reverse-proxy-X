//go:build rwx_origin_lab
package grpc
import (
    "context"
    "net"
    "testing"
    "time"

    "google.golang.org/grpc"
    "google.golang.org/grpc/credentials"
    "google.golang.org/grpc/health"
    hp "google.golang.org/grpc/health/grpc_health_v1"
    "github.com/netbirdio/netbird/shared/rwxorigin"
)
func TestRWXFixedActualTLSGrpcManagementAndSignal(t *testing.T){
    mk:=rwxorigin.LabTLS(t)
    run:=func(name string)(*grpc.Server,net.Listener){
        l,e:=net.Listen("tcp4",rwxorigin.LabIP+":443");if e!=nil{t.Fatal(e)}
        s:=grpc.NewServer(grpc.Creds(credentials.NewTLS(mk(name))))
        h:=health.NewServer();h.SetServingStatus("",hp.HealthCheckResponse_SERVING);hp.RegisterHealthServer(s,h)
        go s.Serve(l)
        return s,l
    }
    good,l:=run(rwxorigin.LabHost)
    for _,component:=range []string{"/management","/signal"} {
        ctx,cancel:=context.WithTimeout(context.Background(),3*time.Second)
        conn,e:=CreateConnection(ctx,rwxorigin.LabHost+":443",true,component);if e!=nil{cancel();t.Fatal(e)}
        r,e:=hp.NewHealthClient(conn).Check(ctx,&hp.HealthCheckRequest{});conn.Close();cancel()
        if e!=nil||r.GetStatus()!=hp.HealthCheckResponse_SERVING{t.Fatal("actual pinned TLS gRPC request failed",e)}
    }
    for _,row:=range []struct{addr,component string;secure bool}{{rwxorigin.LabHost+":443","/management",false},{"wrong.example.net:443","/signal",true},{rwxorigin.LabHost+":444","/management",true},{rwxorigin.LabHost+":443","/flow",true}} {
        ctx,cancel:=context.WithTimeout(context.Background(),time.Second)
        conn,e:=CreateConnection(ctx,row.addr,row.secure,row.component);cancel()
        if e==nil{conn.Close();t.Fatal("accepted unauthorized control endpoint")}
    }
    good.Stop();l.Close()
    wrong,l2:=run("wrong.example.net");defer wrong.Stop();defer l2.Close()
    ctx,cancel:=context.WithTimeout(context.Background(),time.Second);defer cancel()
    conn,e:=CreateConnection(ctx,rwxorigin.LabHost+":443",true,"/management")
    if e==nil{conn.Close();t.Fatal("accepted wrong TLS hostname")}
    t.Log("ACTUAL_PINNED_TLS_GRPC_MANAGEMENT_SIGNAL_HANDSHAKE_PROOF_PASS")
}
