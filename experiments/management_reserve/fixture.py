#!/usr/bin/env python3
"""Disposable two-node real OpenSSH + mTLS commissioning prerequisite proof."""
import hashlib
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import time

ROOT=Path(sys.argv[2])
def readn(sock,n):
    out=b""
    while len(out)<n:
        chunk=sock.recv(n-len(out))
        if not chunk: raise EOFError()
        out+=chunk
    return out

def pin_der(der):
    pub=subprocess.check_output(["openssl","x509","-inform","DER","-pubkey","-noout"],input=der)
    spki=subprocess.check_output(["openssl","pkey","-pubin","-outform","DER"],input=pub)
    return hashlib.sha256(spki).hexdigest()

def cfg(n):
    return json.loads((ROOT/f"node{n}.json").read_text())
def context(server=False,n=1):
    if server:
        ctx=ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        ctx.load_cert_chain(ROOT/f"node{n}.crt",ROOT/f"node{n}.key")
        ctx.load_verify_locations(ROOT/"ca.crt")
        ctx.verify_mode=ssl.CERT_REQUIRED
    else:
        ctx=ssl.create_default_context(cafile=str(ROOT/"ca.crt"))
        ctx.check_hostname=False
        ctx.load_cert_chain(ROOT/"client.crt",ROOT/"client.key")
    ctx.minimum_version=ssl.TLSVersion.TLSv1_3
    return ctx

def serve(n):
    # Health fixture only, independent cert/key per node and mTLS required.
    ctx=context(True,n)
    with socket.socket() as listener:
        listener.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
        listener.bind(("127.0.0.1",2222));listener.listen(10)
        while True:
            raw,_=listener.accept()
            raw.settimeout(3)
            try:
                with ctx.wrap_socket(raw,server_side=True) as tls:
                    request=tls.recv(4096)
                    if not request.startswith(b"GET /health HTTP/1.1\r\n") or b"\r\nAuthorization: Bearer fixture-health\r\n" not in request:
                        tls.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    else:
                        body=json.dumps({"nodeUuid":cfg(n)["nodeUuid"],"status":"ok"}).encode()
                        tls.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: "+str(len(body)).encode()+b"\r\nConnection: close\r\n\r\n"+body)
                    # Wait for client closure, not a half-open relay.
            except (OSError,ssl.SSLError):
                raw.close()

def socks(n,host=None,port=2222,password=None,user=None,auth=True):
    c=cfg(n)
    raw=socket.create_connection(("127.0.0.1",c["brokerPort"]),timeout=4)
    raw.settimeout(4)
    try:
        raw.sendall(b"\x05\x01"+(b"\x02" if auth else b"\x00"))
        method=readn(raw,2)
        if method!=b"\x05\x02":
            raw.close();return method[1],None
        u=(c["nodeUuid"].replace("-","") if user is None else user).encode()
        p=(c["password"] if password is None else password).encode()
        raw.sendall(bytes([1,len(u)])+u+bytes([len(p)])+p)
        a=readn(raw,2)
        if a!=b"\x01\x00":
            raw.close();return a[1],None
        h=(c["address"] if host is None else host).encode()
        raw.sendall(bytes([5,1,0,3,len(h)])+h+port.to_bytes(2,"big"))
        response=readn(raw,10)
        if response[1]!=0:
            raw.close();return response[1],None
        return 0,raw
    except BaseException:
        raw.close();raise

def health(n,expected=None,direct=False,token="fixture-health"):
    c=cfg(n if expected is None else expected)
    if direct:
        raw=socket.create_connection(("127.0.0.1",2222),timeout=4)
    else:
        code,raw=socks(n)
        if code or raw is None: raise ConnectionError("broker unavailable")
    try:
        with context().wrap_socket(raw,server_hostname=c["address"]) as tls:
            if pin_der(tls.getpeercert(binary_form=True)) != c["pin"]:
                raise ValueError("identity mismatch")
            tls.sendall(("GET /health HTTP/1.1\r\nHost: "+c["address"]+
                         "\r\nAuthorization: Bearer "+token+"\r\nConnection: close\r\n\r\n").encode())
            data=b""
            while b"\r\n\r\n" not in data:
                chunk=tls.recv(4096)
                if not chunk:raise EOFError()
                data+=chunk
                if len(data)>8192: raise ValueError("response invalid")
            headers,body=data.split(b"\r\n\r\n",1)
            assert headers.startswith(b"HTTP/1.1 200")
            size=int(next(x.split(b": ",1)[1] for x in headers.split(b"\r\n") if x.startswith(b"Content-Length: ")))
            if len(body)<size:body+=readn(tls,size-len(body))
            assert json.loads(body)=={"status":"ok","nodeUuid":c["nodeUuid"]}
    finally:
        raw.close()

def refuse(action,expected):
    try: action()
    except expected:return
    raise AssertionError("unexpected success")

if sys.argv[1]=="serve":
    serve(int(sys.argv[3]))
elif sys.argv[1]=="direct":
    health(int(sys.argv[3]),direct=True)
elif sys.argv[1]=="initial":
    for i in (1,2):health(i)
    assert socks(1,auth=False)==(255,None)
    assert socks(1,password="0"*64)==(1,None)
    assert socks(1,user=cfg(2)["nodeUuid"].replace("-",""))==(1,None)
    assert socks(1,host=cfg(2)["address"])==(2,None)
    assert socks(1,host="127.0.0.1")==(2,None)
    assert socks(1,port=22)==(2,None)
    refuse(lambda:health(1,expected=2),ValueError)
    refuse(lambda:health(1,token="wrong"),AssertionError)
    print("TWO_REAL_SSH_TUNNELS_MTLS_PIN_AND_SCOPE_OK")
elif sys.argv[1]=="drop":
    refuse(lambda:health(1),(OSError,EOFError,ssl.SSLError))
    health(2)
    print("DROPPED_NODE1_DOES_NOT_SWITCH_TO_NODE2")
else:
    raise ValueError("fixture mode")
