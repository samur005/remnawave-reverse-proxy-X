"""Experimental fixed self-hosted NetBird JOIN policy. No production dispatch.

Stock daemon must be confined to one explicitly approved fixed public IPv4
for management, signal, relay and all ancillary control endpoints. Never
enable this module until actual kernel egress and two-peer lifecycle qualify.
"""
from __future__ import annotations
from dataclasses import dataclass
import ipaddress
import re
from urllib.parse import urlsplit

FIXED_ORIGIN_JOIN_RELEASE_VERIFIED = False
POLICY_DIR = '/var/lib/remnawave-netbird-wizard/fixed-origin-v1'
CLOUD = 'https://api.netbird.io'
FQDN = re.compile(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+\Z')


@dataclass(frozen=True)
class FixedOrigin:
    origin: str
    host: str
    ip: str


def fixed_origin(origin: str, literal: str) -> FixedOrigin:
    """Accept one explicitly approved public IPv4 with one canonical HTTPS host.

    No resolver result is implicitly trusted or selected by this function.
    The administrator must independently verify this is their fixed TLS server.
    """
    if not isinstance(origin,str) or not origin.isascii() or len(origin)>253:
        raise ValueError('Invalid fixed management origin')
    try:
        url=urlsplit(origin)
        host=url.hostname
        if (not host or not FQDN.fullmatch(host) or len(host)>253
            or not any(c.isalpha() for c in host.rsplit('.',1)[-1])
            or host.endswith(('.localhost','.local','.internal','.test','.invalid','.example','.onion'))
            or origin!='https://'+host or url.username or url.password or url.port or url.path or url.query or url.fragment
            or host=='netbird.io' or host.endswith('.netbird.io')):
            raise ValueError('Only an explicitly approved fixed self-hosted TLS origin is supported')
        if not isinstance(literal,str) or not literal.isascii():
            raise ValueError('Invalid fixed address')
        ip=ipaddress.IPv4Address(literal)
        if (str(ip)!=literal or not ip.is_global or ip.is_multicast or ip.is_reserved
            or ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_unspecified):
            raise ValueError('Fixed management address must be public IPv4')
        return FixedOrigin(origin,host,str(ip))
    except (ValueError,TypeError) as e:
        raise ValueError('Invalid fixed management origin/address') from None


def render_policy(spec: FixedOrigin) -> dict[str,str]:
    """Return candidate unit-local files only; caller must guard ownership.

    The private hosts/resolver policy is defense in depth. Only an actual
    proven per-unit cgroup IP filter binds all daemon IP sockets to the fixed
    address. No host-wide DNS, route or firewall configuration is generated.
    """
    checked=fixed_origin(spec.origin,spec.ip)
    if spec!=checked:raise ValueError('Invalid fixed management spec')
    return {
        'hosts':f'127.0.0.1 localhost\n::1 localhost\n{spec.ip} {spec.host}\n',
        'resolv.conf':f'nameserver {spec.ip}\noptions attempts:1 timeout:1\n',
        'nsswitch.conf':'passwd: files\ngroup: files\nshadow: files\nhosts: files dns\nnetworks: files\nprotocols: files\nservices: files\n',
        'unit.conf':f'''[Service]
# Unit-owned egress/ingress only. Never modify the host's global firewall.
IPAddressAllow=
IPAddressDeny=
IPAddressAllow={spec.ip}/32
IPAddressDeny=any
BindReadOnlyPaths={POLICY_DIR}/hosts:/etc/hosts
BindReadOnlyPaths={POLICY_DIR}/resolv.conf:/etc/resolv.conf
BindReadOnlyPaths={POLICY_DIR}/nsswitch.conf:/etc/nsswitch.conf
Environment=GODEBUG=netdns=go
Environment=NB_FORCE_RELAY=true
ProtectControlGroups=yes
NoNewPrivileges=yes
CapabilityBoundingSet=~CAP_SYS_ADMIN CAP_BPF CAP_SYS_MODULE CAP_SYS_PTRACE CAP_NET_RAW
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
'''
    }


def join_flags(spec: FixedOrigin) -> tuple[str,...]:
    checked=fixed_origin(spec.origin,spec.ip)
    if spec!=checked:raise ValueError('Invalid fixed management spec')
    return ('--management-url',spec.origin,'--force-relay=true','--allow-remote-jobs=false',
            '--disable-dns=true','--disable-client-routes=true','--disable-server-routes=true',
            '--disable-firewall=false','--disable-ipv6=true')
