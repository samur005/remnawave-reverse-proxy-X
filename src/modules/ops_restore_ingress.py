"""Conservative Linux restore fence; private candidate is inaccessible to host/WAN.
Prototype until tested against the exact supported Docker+nft host.
"""
from __future__ import annotations

import ipaddress
import json
import re
import hashlib

from ops_restore_transaction import RestoreTransactionError

BRIDGE = re.compile(r"br-[0-9a-f]{12}\Z")
NAME = re.compile(r"rwx_restore_[0-9a-f]{16}\Z")
PORTS = (3000, 3001, 3010, 6767)
CHAINS = {"input": "input", "output": "output", "forward": "forward"}
PRIORITY = -200

def reject(reason):
    raise RestoreTransactionError(reason)

def match(left, right, op="=="):
    return {"match": {"op": op, "left": left, "right": right}}

def meta(field):
    return {"meta": {"key": field}}

def payload(proto, field):
    return {"payload": {"protocol": proto, "field": field}}

DROP = {"drop": None}

class IngressFence:
    def __init__(self, *, run, name, bridge, subnet):
        if not isinstance(name, str) or not NAME.fullmatch(name) or not isinstance(bridge, str) or not BRIDGE.fullmatch(bridge):
            reject("invalid_fence_identity")
        try:
            network = ipaddress.IPv4Network(subnet)
            if str(network) != subnet or not network.is_private or network.prefixlen < 16 or network.prefixlen > 28:
                raise ValueError
        except (ValueError,TypeError):
            reject("invalid_fence_subnet")
        self.run, self.name, self.bridge, self.subnet = run, name, bridge, subnet
        self.net = network

    def _address(self, field):
        return match(payload("ip",field), {"prefix":{"addr": str(self.net.network_address),"len":self.net.prefixlen}})

    def rules(self):
        # Output at pre-DNAT priority: block published loopback ports even if a
        # Docker userland proxy is present, and direct bridge IP connections.
        # Forward at this hook sees post-prerouting DNAT: block other network
        # members and every off-network candidate connection (both directions).
        b=self.bridge
        out={"input":[[match(meta("iifname"), b), DROP], [self._address("saddr"),DROP]],
             "output":[[match(meta("oifname"), b), DROP], [self._address("daddr"),DROP]],
             "forward":[[match(meta("iifname"), b), match(meta("oifname"), b,"!="),DROP],
                        [match(meta("oifname"), b), match(meta("iifname"), b,"!="),DROP],
                        [self._address("saddr"),match(meta("oifname"), b,"!="),DROP],
                        [self._address("daddr"),match(meta("iifname"), b,"!="),DROP]]}
        for port in PORTS:
            out["output"].extend([
                [match(payload("ip","daddr"),{"prefix":{"addr":"127.0.0.0","len":8}}),
                 match(payload("tcp","dport"),port),DROP],
                [match(payload("ip6","daddr"),"::1"),match(payload("tcp","dport"),port),DROP],
            ])
        # Match local source addresses as well, even when Docker proxy delivers
        # via a local loopback route. Other local services including SSH stay up.
        return out

    def _table(self):
        raw=self.run(["nft","-j","list","tables"])
        try:
            tables=json.loads(raw)["nftables"]
            return [x["table"] for x in tables if "table" in x and x["table"].get("family")=="inet" and x["table"].get("name")==self.name]
        except (ValueError,TypeError,KeyError):
            reject("fence_inventory_unavailable")

    @staticmethod
    def _strip_meta(obj, keep):
        if not isinstance(obj,dict):reject("fence_invalid_kernel_state")
        return {k:v for k,v in obj.items() if k in keep}

    def _expected(self):
        result=[("table", {"family":"inet","name":self.name})]
        for c in CHAINS:
            result.append(("chain",{"family":"inet","table":self.name,"name":c,"type":"filter","hook":c,"prio":PRIORITY,"policy":"accept"}))
            for expr in self.rules()[c]:
                result.append(("rule", {"family":"inet","table":self.name,"chain":c,"expr":expr}))
        return result

    @staticmethod
    def _normal_expr(expr):
        # nft's JSON output may canonicalize TCP/IPv6 payload terms and
        # IPv4 prefixes, but semantic mismatches must not be accepted.
        if not isinstance(expr,list):reject("fence_invalid_kernel_state")
        return expr

    def expected_fingerprint(self):
        raw=json.dumps(self._expected(),sort_keys=True,separators=(",",":")).encode()
        return hashlib.sha256(raw).hexdigest()

    @staticmethod
    def _canonical_objects(objects):
        # nft 1.0.9 lists all chain declarations before the rules, whereas
        # other kernels/libnft builds may interleave declarations and rules.
        # Only object ordering across independent chains is non-semantic.
        # Preserve EXACT rule order within each chain; reject unknown chains,
        # duplicate table/chain declarations, extra objects, and extra rules.
        tables=[];chains={};rules={c:[] for c in CHAINS}
        for kind,obj in objects:
            if kind=="table":
                tables.append(obj)
            elif kind=="chain":
                name=obj.get("name")
                if name not in CHAINS or name in chains:reject("fence_rules_not_verified")
                chains[name]=obj
            elif kind=="rule":
                name=obj.get("chain")
                if name not in CHAINS:reject("fence_rules_not_verified")
                rules[name].append(obj)
            else:reject("fence_unexpected_object")
        if len(tables)!=1 or set(chains)!=set(CHAINS):reject("fence_rules_not_verified")
        return {"table":tables[0],"chains":chains,"rules":rules}

    def verify(self):
        if len(self._table())!=1:reject("restore_fence_missing")
        try:
            items=json.loads(self.run(["nft","-j","list","table","inet",self.name]))["nftables"]
            actual=[]
            for item in items:
                if set(item)=={"metainfo"}:continue
                if len(item)!=1:reject("fence_invalid_kernel_state")
                k,v=next(iter(item.items()))
                if k not in ("table","chain","rule"):reject("fence_unexpected_object")
                keep={"table":{"family","name"},"chain":{"family","table","name","type","hook","prio","policy"},"rule":{"family","table","chain","expr"}}[k]
                # Unknown semantics (flags, devices, comments or explicit
                # handles aside) are not loosely ignored.
                if set(v)-keep-{"handle","index","comment"}:reject("fence_unexpected_attribute")
                value=self._strip_meta(v,keep)
                if k=="rule":value["expr"]=self._normal_expr(value["expr"])
                actual.append((k,value))
            if self._canonical_objects(actual)!=self._canonical_objects(self._expected()):
                reject("fence_rules_not_verified")
        except (ValueError,TypeError,KeyError):
            reject("fence_invalid_kernel_state")
        return True

    def ensure(self):
        if self._table():
            return self.verify()
        # A single nft transaction: either all chains+rules become visible
        # simultaneously, or none do. No global firewall flush or rule change.
        commands=[]
        for k,v in self._expected():commands.append({"add":{k:v}})
        data=json.dumps({"nftables":commands},separators=(",",":")).encode()
        self.run(["nft","-j","-c","-f","-"],input_bytes=data)
        self.run(["nft","-j","-f","-"],input_bytes=data)
        return self.verify()

    def release(self):
        # Do not delete any table that was not verified as exactly ours.
        if not self._table():return
        self.verify()
        self.run(["nft","delete","table","inet",self.name])
        if self._table():reject("restore_fence_not_removed")
