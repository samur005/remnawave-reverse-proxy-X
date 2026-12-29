"""Experimental RFC1918 reverse-SSH management commissioning broker.

No panel/DB API, no route switch, no installation by the maintenance daemon.
Only an explicitly provisioned root-private record can launch a lab listener.
This stage matches the backend RFC1918 address/port and machine SOCKS wire.
It still cannot authorize route changes; no production commissioning.

The reverse SSH listener is separate and externally commissioned. Its remote
target is untrusted until the backend's independent TLS/auth probe succeeds.
"""
import asyncio
from dataclasses import dataclass
import hmac
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import sys

ROOT = Path("/var/lib/remnawave-management-rfc1918-lab")
UUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
HEX = re.compile(r"[0-9a-f]{64}")
DOMAIN = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?")
MAX_CONNECTIONS = 16
HANDSHAKE_SECONDS = 5
SESSION_SECONDS = 30

class Refused(Exception):
    """Fixed internal errors; never include a secret or request target."""

@dataclass(frozen=True, repr=False)
class Scope:
    node_uuid: str
    address: str
    pin: str
    password: str
    broker_port: int
    reverse_port: int
    broker_host: str
    peer_source: str

    @property
    def username(self):
        return self.node_uuid.replace("-", "").encode("ascii")

def _valid_address(value):
    if not isinstance(value, str) or len(value) > 253:
        return False
    try:
        ip = ipaddress.IPv4Address(value)
        return ip.is_global and str(ip) == value
    except ValueError:
        return bool(DOMAIN.fullmatch(value)) and not value.endswith(
            (".localhost", ".local", ".internal", ".invalid", ".test", ".example", ".onion")
        )

def private_ip(value):
    try:
        ip=ipaddress.IPv4Address(value)
        return str(ip)==value and any(ip in ipaddress.IPv4Network(n) for n in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16'))
    except (TypeError,ValueError):
        return False

def parse_scope(raw, expected_uuid):
    try:
        obj = json.loads(raw, object_pairs_hook=_unique_dict)
        if (not isinstance(obj,dict) or set(obj) != {
                "nodeUuid", "address", "pin", "password", "brokerPort", "reversePort", "brokerHost", "peerSource"
            } or obj["nodeUuid"] != expected_uuid or
            not UUID.fullmatch(expected_uuid) or not _valid_address(obj["address"]) or
            not HEX.fullmatch(obj["pin"]) or not HEX.fullmatch(obj["password"]) or
            type(obj["brokerPort"]) is not int or not 35000 <= obj["brokerPort"] < 40000 or
            type(obj["reversePort"]) is not int or not 30000 <= obj["reversePort"] < 35000 or
            not private_ip(obj["brokerHost"]) or not private_ip(obj["peerSource"]) or
            obj["brokerHost"]==obj["peerSource"]):
            raise Refused()
        return Scope(expected_uuid,obj["address"],obj["pin"],obj["password"],
                     obj["brokerPort"],obj["reversePort"],obj["brokerHost"],obj["peerSource"])
    except (ValueError, TypeError, KeyError, AttributeError):
        raise Refused() from None

def _unique_dict(pairs):
    d = {}
    for key,value in pairs:
        if key in d:
            raise Refused()
        d[key] = value
    return d

def load_scope(node_uuid, root=ROOT):
    if os.geteuid()!=0 or not UUID.fullmatch(node_uuid):
        raise Refused()
    flags=os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK
    parent=os.open(root,flags|os.O_DIRECTORY)
    try:
        st=os.fstat(parent)
        if st.st_uid!=0 or stat.S_IMODE(st.st_mode)!=0o700:
            raise Refused()
        fd=os.open(node_uuid+".json", flags, dir_fd=parent)
        try:
            st=os.fstat(fd)
            if (not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or
                    stat.S_IMODE(st.st_mode)!=0o600 or st.st_nlink!=1 or
                    not 1<=st.st_size<=4096):
                raise Refused()
            raw=os.read(fd,4097)
            end=os.fstat(fd)
            if len(raw)!=st.st_size or end.st_mtime_ns!=st.st_mtime_ns or end.st_size!=st.st_size:
                raise Refused()
            return parse_scope(raw,node_uuid)
        finally:
            os.close(fd)
    finally:
        os.close(parent)

async def _read(reader,n):
    if not 0<n<=255:
        raise Refused()
    return await reader.readexactly(n)

async def _write(writer,data):
    writer.write(data)
    await writer.drain()

async def _relay(reader,writer):
    while True:
        chunk=await reader.read(32768)
        if not chunk:
            if writer.can_write_eof():
                writer.write_eof()
                await writer.drain()
            return
        await _write(writer,chunk)

async def _close(writer):
    if writer is not None:
        writer.close()
        try:
            await asyncio.wait_for(writer.wait_closed(),1)
        except (OSError, asyncio.TimeoutError):
            pass

class Broker:
    def __init__(self,scope):
        self.scope=scope
        self.active=0

    async def _authorize(self,reader,writer):
        version,count=await _read(reader,2)
        if version!=5 or not count:
            raise Refused()
        methods=await _read(reader,count)
        if 2 not in methods:
            await _write(writer,b"\x05\xff")
            raise Refused()
        await _write(writer,b"\x05\x02")
        version,length=await _read(reader,2)
        if version!=1 or not length:
            raise Refused()
        user=await _read(reader,length)
        password=await _read(reader,(await _read(reader,1))[0])
        ok=(hmac.compare_digest(user,self.scope.username) &
            hmac.compare_digest(password,self.scope.password.encode("ascii")))
        await _write(writer,b"\x01\x00" if ok else b"\x01\x01")
        if not ok:
            raise Refused()
        version,command,reserved,kind=await _read(reader,4)
        if version!=5 or reserved!=0 or command!=1 or kind not in (1,3):
            await _write(writer,b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
            raise Refused()
        if kind==1:
            target=str(ipaddress.IPv4Address(await _read(reader,4)))
        else:
            target=(await _read(reader,(await _read(reader,1))[0])).decode("ascii")
        port=int.from_bytes(await _read(reader,2),"big")
        if target!=self.scope.address or port!=2222:
            await _write(writer,b"\x05\x02\x00\x01\x00\x00\x00\x00\x00\x00")
            raise Refused()

    async def handle(self,reader,writer):
        peer=writer.get_extra_info('peername')
        if not peer or peer[0]!=self.scope.peer_source or self.active>=MAX_CONNECTIONS:
            await _close(writer)
            return
        self.active+=1
        remote_writer=None
        tasks=[]
        try:
            await asyncio.wait_for(self._authorize(reader,writer),HANDSHAKE_SECONDS)
            try:
                remote_reader,remote_writer=await asyncio.wait_for(
                    asyncio.open_connection("127.0.0.1",self.scope.reverse_port),
                    HANDSHAKE_SECONDS)
            except (OSError,asyncio.TimeoutError):
                await _write(writer,b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00")
                return
            await _write(writer,b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00")
            tasks=[asyncio.create_task(_relay(reader,remote_writer)),
                   asyncio.create_task(_relay(remote_reader,writer))]
            await asyncio.wait_for(asyncio.gather(*tasks),SESSION_SECONDS)
        except (Refused,OSError,ValueError,UnicodeError,asyncio.IncompleteReadError,asyncio.TimeoutError):
            pass
        finally:
            for task in tasks:
                task.cancel()
            if tasks:
                await asyncio.gather(*tasks,return_exceptions=True)
            await _close(remote_writer)
            await _close(writer)
            self.active-=1

    async def serve(self):
        server=await asyncio.start_server(self.handle,self.scope.broker_host,
                                          self.scope.broker_port,backlog=MAX_CONNECTIONS)
        async with server:
            await server.serve_forever()

def main():
    # No arbitrary host, forwarding destination, record path, secret or
    # service options may be supplied on the command line.
    if len(sys.argv)!=2:
        raise Refused()
    scope=load_scope(sys.argv[1])
    asyncio.run(Broker(scope).serve())

if __name__=="__main__":
    try:
        main()
    except (Refused,OSError,KeyboardInterrupt):
        print("Management commissioning broker stopped",file=sys.stderr)
        sys.exit(1)
