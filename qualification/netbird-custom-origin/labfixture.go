//go:build rwx_origin_lab

package rwxorigin

import (
    "crypto/ecdsa"
    "crypto/elliptic"
    "crypto/rand"
    "crypto/tls"
    "crypto/x509"
    "crypto/x509/pkix"
    "encoding/pem"
    "math/big"
    "os"
    "path/filepath"
    "testing"
    "time"
)

const LabHost="mesh.example.net"
const LabIP="8.8.4.4" // installed ONLY inside a no-egress test network namespace

func LabTLS(t testing.TB) func(string)*tls.Config {
    t.Helper()
    t.Setenv("RWX_NB_FIXED_HOST",LabHost)
    t.Setenv("RWX_NB_FIXED_IP",LabIP)
    key,err:=ecdsa.GenerateKey(elliptic.P256(),rand.Reader);if err!=nil{t.Fatal(err)}
    now:=time.Now()
    ca:=&x509.Certificate{SerialNumber:big.NewInt(1),Subject:pkix.Name{CommonName:"RWX isolated test CA"},NotBefore:now.Add(-time.Hour),NotAfter:now.Add(time.Hour),IsCA:true,BasicConstraintsValid:true,KeyUsage:x509.KeyUsageCertSign|x509.KeyUsageCRLSign}
    raw,err:=x509.CreateCertificate(rand.Reader,ca,ca,&key.PublicKey,key);if err!=nil{t.Fatal(err)}
    certPath:=filepath.Join(t.TempDir(),"lab-ca.pem")
    if err:=os.WriteFile(certPath,pem.EncodeToMemory(&pem.Block{Type:"CERTIFICATE",Bytes:raw}),0600);err!=nil{t.Fatal(err)}
    t.Setenv("SSL_CERT_FILE",certPath)
    t.Setenv("SSL_CERT_DIR","")
    return func(name string)*tls.Config {
        leafKey,err:=ecdsa.GenerateKey(elliptic.P256(),rand.Reader);if err!=nil{t.Fatal(err)}
        serial,err:=rand.Int(rand.Reader,new(big.Int).Lsh(big.NewInt(1),128));if err!=nil{t.Fatal(err)}
        leaf:=&x509.Certificate{SerialNumber:serial,Subject:pkix.Name{CommonName:name},DNSNames:[]string{name},NotBefore:now.Add(-time.Hour),NotAfter:now.Add(time.Hour),KeyUsage:x509.KeyUsageDigitalSignature,ExtKeyUsage:[]x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
        cert,err:=x509.CreateCertificate(rand.Reader,leaf,ca,&leafKey.PublicKey,key);if err!=nil{t.Fatal(err)}
        return &tls.Config{MinVersion:tls.VersionTLS12,Certificates:[]tls.Certificate{{Certificate:[][]byte{cert},PrivateKey:leafKey}}}
    }
}
