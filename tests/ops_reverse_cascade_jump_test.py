import pathlib, sys, tempfile, unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src" / "modules"))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import ops_reverse_cascade as rc
import ops_bridge as b
from ops_bridge_test import FakePanel, E, X, H, S1

JUMP_A_UUID = "66666666-6666-4666-8666-666666666666"
JUMP_B_UUID = "77777777-7777-4777-8777-777777777777"

PUB_EXIT = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGV/d4lJjo+qnbevwYHGx+LV7+f5uf7/Gg0nHzHxNjdS"
PUB_ENTRY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGV1goeVUJKgq7Oru8jN25bY5vH58QEOEyHcHiw3PzdH"
PUB_JUMP_A = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGp8e4VJhFeZp7K6t8nI0pbRpOb0/wcEFhUf4x7xM0FM"
PUB_JUMP_B = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGp8e4VJhVeZp7K6t8nI0pbSpOb0/wcEFhUf4x/xM0FM"
PUB_PANEL = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHBofHqIUJKgq7O2rsLAzpbY5vH5/PQIBhTcHiw3P0I6"


class JumpFakePanel(FakePanel):
    def __init__(self):
        super().__init__()
        self.ns[JUMP_A_UUID] = {
            "uuid": JUMP_A_UUID, "name": "Japan Jump", "address": "1.1.1.1",
            "port": 2222, "isConnected": True,
            "configProfile": {"activeConfigProfileUuid": None, "activeInbounds": []},
        }
        self.ns[JUMP_B_UUID] = {
            "uuid": JUMP_B_UUID, "name": "Finland Jump", "address": "2.2.2.2",
            "port": 2222, "isConnected": True,
            "configProfile": {"activeConfigProfileUuid": None, "activeInbounds": []},
        }


class JumpFakeRemote:
    def __init__(self, state, address, configured):
        self.state = state
        self.address = address
        self.configured = configured
        self.is_panel = (configured == rc.PANEL_CONFIGURED_ADDR)
        self.ssh_port = 2222 if address == "2.2.2.2" else 22
        self._key = configured if self.is_panel else address

    def run(self, script, timeout=30):
        if "ssh_host_ed25519_key.pub" in script:
            return "OK"
        return ""

    def firewall_mode(self):
        return "iptables"

    def port_preflight(self, spec, side, ident):
        return self.address

    def jump_preflight(self):
        if self.state.get("fail_panel_to_jump") == self._key:
            raise b.BridgeError("SSH timeout к промежуточному узлу")
        if self.is_panel:
            return {"egressIp": "3.3.3.3", "sshPort": 22, "hostPublic": PUB_PANEL}
        if self.address == "1.1.1.1":
            return {"egressIp": "1.1.1.1", "sshPort": 22, "hostPublic": PUB_JUMP_A}
        if self.address == "2.2.2.2":
            return {"egressIp": "2.2.2.2", "sshPort": 2222, "hostPublic": PUB_JUMP_B}
        return {"egressIp": self.address, "sshPort": 22, "hostPublic": PUB_JUMP_A}

    def tcp_probe(self, host, port, *, expect_ssh_banner=False):
        if (self._key, host) in self.state.get("fail_tcp", set()):
            return {"ok": False, "detail": f"нет TCP-доступа {self._key} -> {host}:{port}"}
        return {"ok": True, "detail": f"TCP {host}:{port} доступен"}

    def e2e_jump_probe(self, re, rx, *, entry_ip, entry_ssh_port, cascade_ssh_port, exit_egress, jump_info, existing_cascade=False):
        if self._key in self.state.get("fail_jump_to_entry", set()):
            return ({"ok": False, "detail": f"jump {self._key} -> {entry_ip} недоступен"},
                    {"ok": False, "detail": "пропущено"})
        if self._key in self.state.get("fail_e2e", set()):
            return ({"ok": True, "detail": "TCP ок"},
                    {"ok": False, "detail": "SSH handshake через jump отклонён"})
        return ({"ok": True, "detail": f"TCP {entry_ip}:{cascade_ssh_port} доступен"},
                {"ok": True, "detail": "SSH handshake exit->jump->entry подтверждён"})

    def validate_config(self, cfg):
        return None

    def create_exit_key(self, ident):
        self.state.setdefault("exit_keys", {})[ident] = PUB_EXIT
        return PUB_EXIT

    def read_cascade_key(self, ident, filename):
        if filename == "client_key.pub":
            return PUB_EXIT
        if filename == "host_key.pub":
            return PUB_ENTRY
        raise b.BridgeError("unknown key")

    def prepare_entry(self, ident, spec, source_ip, public_key):
        self.state.setdefault("entry_source", {})[ident] = source_ip
        self.state.setdefault("entry_units", set()).add(ident)
        return PUB_ENTRY

    def update_entry_source(self, ident, spec, source_ip, client_pub):
        self.state.setdefault("entry_source", {})[ident] = source_ip

    def start_entry(self, ident, spec):
        self.state.setdefault("entry_started", set()).add(ident)

    def verify_entry(self, ident, spec):
        if ident not in self.state.get("entry_started", set()):
            raise b.BridgeError("entry not running")

    def start_exit(self, ident, spec, entry_ip, host_pub, *, jump=None):
        self.state.setdefault("exit_jump", {})[ident] = jump
        self.state.setdefault("exit_started", set()).add(ident)
        self.state.setdefault("exit_unit_text", {})[ident] = rc.client_unit(
            ident, spec, entry_ip, jump=jump
        )
        self.state.setdefault("exit_kh_text", {})[ident] = rc.known_hosts(
            host_pub, spec, entry_ip, jump=jump
        )

    def update_exit_target(self, ident, spec, entry_ip, host_pub, *, jump=None):
        self.start_exit(ident, spec, entry_ip, host_pub, jump=jump)

    def verify_exit(self, ident, spec):
        if ident not in self.state.get("exit_started", set()):
            raise b.BridgeError("exit not running")

    def install_jump_key(self, comment, line):
        self.state.setdefault("jump_keys", {}).setdefault(self._key, {})[comment] = line

    def remove_jump_key(self, comment):
        self.state.setdefault("jump_keys", {}).setdefault(self._key, {}).pop(comment, None)

    def has_jump_key(self, comment):
        return comment in self.state.get("jump_keys", {}).get(self._key, {})

    def firewall(self, port, source, proto, comment, delete=False):
        rules = self.state.setdefault("firewall", {}).setdefault(self._key, [])
        if delete:
            rules[:] = [r for r in rules if r != (port, source, proto, comment)]
        else:
            rules.append((port, source, proto, comment))

    def probe(self, config, expected_ip):
        self.state.setdefault("probe_calls", []).append(self.address)
        if self.state.get("fail_probe"):
            raise b.BridgeError("probe failed")
        return expected_ip

    def cleanup(self, ident, side, spec, entry_ip=None, jump=None):
        if side == "entry":
            self.state.get("entry_started", set()).discard(ident)
            self.state.get("entry_units", set()).discard(ident)
        elif side == "exit":
            self.state.get("exit_started", set()).discard(ident)
            self.state.get("exit_keys", {}).pop(ident, None)

    def verify_removed(self, ports, markers, *, ident=None, side=None):
        left = [r for r in self.state.get("firewall", {}).get(self._key, []) if r[3] in markers]
        return {"firewallMarkersGone": len(left) == 0, "remainingMarkers": [r[3] for r in left],
                "unitsGone": True, "openPorts": [], "portsClosed": {}, "unitLeftovers": [],
                "allClean": len(left) == 0}


class ReverseCascadeJumpTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = pathlib.Path(self.tmp.name)
        self.panel = JumpFakePanel()
        self.state = {}
        self.orig_enrolled = b.enrolled_targets
        self.orig_sleep = b.time.sleep
        b.time.sleep = lambda _: None
        b.enrolled_targets = lambda a, c=None: [a] if a in {"8.8.8.8", "9.9.9.9", "1.1.1.1", "2.2.2.2"} else []

    def tearDown(self):
        b.enrolled_targets = self.orig_enrolled
        b.time.sleep = self.orig_sleep
        self.tmp.cleanup()

    def rf(self, addr, cfg):
        return JumpFakeRemote(self.state, addr, cfg)

    def backup_ok(self):
        return {"status": "ok", "pgRestoreList": True, "backup": {"id": "bk-1"}}

    def base_payload(self, jump_uuid=JUMP_A_UUID):
        p = {
            "entryUuid": E,
            "exitUuid": X,
            "sourceHostUuid": H,
            "clientPort": 8443,
            "bridgePort": 39443,
            "tunnelPort": 39444,
            "sshPort": 39222,
            "remark": "RU via JP",
            "mode": "reverse",
            "squadUuids": [S1],
        }
        if jump_uuid is not None:
            p["jumpUuid"] = jump_uuid
        return p

    def test_create_with_jump_and_full_remove(self):
        self.state["fail_tcp"] = {("9.9.9.9", "8.8.8.8")}

        # 1. Direct plan fails with clear suggestion
        bad_direct = rc.dispatch("tunnels.cascade.plan", self.base_payload(None),
                                 directory=self.dir, panel_factory=lambda: self.panel,
                                 remote_factory=self.rf, experimental=True)
        self.assertEqual(bad_direct["status"], "error")
        self.assertFalse(bad_direct["preflight"]["directExitToEntry"]["ok"])
        self.assertIn("промежуточный узел", bad_direct["message"])

        # 2. Plan with Jump A passes even though directExitToEntry is False
        plan = rc.dispatch("tunnels.cascade.plan", self.base_payload(JUMP_A_UUID),
                           directory=self.dir, panel_factory=lambda: self.panel,
                           remote_factory=self.rf, experimental=True)
        self.assertEqual(plan["status"], "ok")
        self.assertEqual(plan["jump"]["uuid"], JUMP_A_UUID)
        self.assertFalse(plan["preflight"]["directExitToEntry"]["ok"])
        self.assertTrue(plan["preflight"]["panelToJump"]["ok"])
        self.assertTrue(plan["preflight"]["exitToJump"]["ok"])
        self.assertTrue(plan["preflight"]["jumpToEntry"]["ok"])
        self.assertTrue(plan["preflight"]["endToEndHandshake"]["ok"])

        # 3. Apply creates cascade with restricted jump key, ProxyCommand, entry source=jumpIp, host note
        res = rc.dispatch("tunnels.cascade.apply", {"planId": plan["planId"]},
                          directory=self.dir, panel_factory=lambda: self.panel,
                          remote_factory=self.rf, backup_create=self.backup_ok, experimental=True)
        self.assertEqual(res["status"], "ok")
        op_id = res["operationId"]
        jcomment = rc.jump_comment(op_id)
        jline = self.state["jump_keys"]["1.1.1.1"][jcomment]
        self.assertIn('from="9.9.9.9",restrict,port-forwarding,permitopen="8.8.8.8:39222"', jline)
        self.assertIn(jcomment, jline)
        self.assertEqual(self.state["entry_source"][op_id], "1.1.1.1")
        self.assertIn("ProxyCommand=", self.state["exit_unit_text"][op_id])
        self.assertIn("-W %%h:%%p root@1.1.1.1", self.state["exit_unit_text"][op_id])
        self.assertIn("1.1.1.1 " + PUB_JUMP_A, self.state["exit_kh_text"][op_id])
        self.assertEqual(self.panel.host(res["hostUuid"])["serverDescription"], "Каскад через: Japan Jump")
        # The subscription (client) probe must run from the jump node: the exit
        # may not reach the entry directly. The tunnel probe still runs on entry.
        self.assertIn("1.1.1.1", self.state.get("probe_calls", []))
        self.assertNotIn("9.9.9.9", self.state.get("probe_calls", []))

        # 4. Catalog exposes jumpOptions + jump info on managedCascades
        cat = rc.dispatch("tunnels.cascade.catalog", {},
                          directory=self.dir, panel_factory=lambda: self.panel,
                          remote_factory=self.rf, experimental=True)
        self.assertTrue(any(o["uuid"] == "panel" for o in cat["jumpOptions"]))
        self.assertEqual(cat["managedCascades"][0]["jumpUuid"], JUMP_A_UUID)
        self.assertEqual(cat["managedCascades"][0]["jumpName"], "Japan Jump")

        # 5. Full remove deletes jump_key and verifies its absence
        rplan = rc.dispatch("tunnels.cascade.remove.plan", {"operationId": op_id},
                            directory=self.dir, panel_factory=lambda: self.panel,
                            remote_factory=self.rf, experimental=True)
        self.assertEqual(rplan["status"], "ok")
        self.assertTrue(any(item["kind"] == "jump_key" for item in rplan["items"]))
        rres = rc.dispatch("tunnels.cascade.remove.apply", {"planId": rplan["planId"]},
                           directory=self.dir, panel_factory=lambda: self.panel,
                           remote_factory=self.rf, backup_create=self.backup_ok, experimental=True)
        self.assertEqual(rres["status"], "ok")
        self.assertNotIn(jcomment, self.state["jump_keys"].get("1.1.1.1", {}))

    def test_per_hop_preflight_failures(self):
        self.state["fail_panel_to_jump"] = "1.1.1.1"
        r = rc.dispatch("tunnels.cascade.plan", self.base_payload(JUMP_A_UUID),
                        directory=self.dir, panel_factory=lambda: self.panel,
                        remote_factory=self.rf, experimental=True)
        self.assertEqual(r["status"], "error")
        self.assertFalse(r["preflight"]["panelToJump"]["ok"])
        self.state.clear()

        self.state["fail_tcp"] = {("9.9.9.9", "1.1.1.1")}
        r = rc.dispatch("tunnels.cascade.plan", self.base_payload(JUMP_A_UUID),
                        directory=self.dir, panel_factory=lambda: self.panel,
                        remote_factory=self.rf, experimental=True)
        self.assertEqual(r["status"], "error")
        self.assertFalse(r["preflight"]["exitToJump"]["ok"])
        self.state.clear()

        self.state["fail_jump_to_entry"] = {"1.1.1.1"}
        r = rc.dispatch("tunnels.cascade.plan", self.base_payload(JUMP_A_UUID),
                        directory=self.dir, panel_factory=lambda: self.panel,
                        remote_factory=self.rf, experimental=True)
        self.assertEqual(r["status"], "error")
        self.assertFalse(r["preflight"]["jumpToEntry"]["ok"])
        self.state.clear()

        self.state["fail_e2e"] = {"1.1.1.1"}
        r = rc.dispatch("tunnels.cascade.plan", self.base_payload(JUMP_A_UUID),
                        directory=self.dir, panel_factory=lambda: self.panel,
                        remote_factory=self.rf, experimental=True)
        self.assertEqual(r["status"], "error")
        self.assertFalse(r["preflight"]["endToEndHandshake"]["ok"])
        self.assertEqual(list(self.dir.glob("plan-*.json")), [])

    def test_change_and_remove_jump_and_panel_option(self):
        p = rc.dispatch("tunnels.cascade.plan", self.base_payload("panel"),
                        directory=self.dir, panel_factory=lambda: self.panel,
                        remote_factory=self.rf, experimental=True)
        self.assertEqual(p["status"], "ok")
        self.assertEqual(p["jump"]["uuid"], "panel")
        res = rc.dispatch("tunnels.cascade.apply", {"planId": p["planId"]},
                          directory=self.dir, panel_factory=lambda: self.panel,
                          remote_factory=self.rf, backup_create=self.backup_ok, experimental=True)
        self.assertEqual(res["status"], "ok")
        op_id = res["operationId"]
        jcomment = rc.jump_comment(op_id)
        self.assertIn(jcomment, self.state["jump_keys"][rc.PANEL_CONFIGURED_ADDR])
        self.assertEqual(self.panel.host(res["hostUuid"])["serverDescription"], "Каскад через: Панель (текущий сервер)")

        # Switch jump: panel -> Jump B (custom SSH port 2222)
        jp = rc.dispatch("tunnels.cascade.jump.plan", {"operationId": op_id, "jumpUuid": JUMP_B_UUID},
                         directory=self.dir, panel_factory=lambda: self.panel,
                         remote_factory=self.rf, experimental=True)
        self.assertEqual(jp["status"], "ok")
        jr = rc.dispatch("tunnels.cascade.jump.apply", {"planId": jp["planId"]},
                         directory=self.dir, panel_factory=lambda: self.panel,
                         remote_factory=self.rf, backup_create=self.backup_ok, experimental=True)
        self.assertEqual(jr["status"], "ok")
        self.assertNotIn(jcomment, self.state["jump_keys"].get(rc.PANEL_CONFIGURED_ADDR, {}))
        self.assertIn(jcomment, self.state["jump_keys"]["2.2.2.2"])
        self.assertIn("-p 2222", self.state["exit_unit_text"][op_id])
        self.assertIn("[2.2.2.2]:2222 " + PUB_JUMP_B, self.state["exit_kh_text"][op_id])
        self.assertEqual(self.state["entry_source"][op_id], "2.2.2.2")
        self.assertEqual(self.panel.host(res["hostUuid"])["serverDescription"], "Каскад через: Finland Jump")

        # Try removing jump when direct fails -> refused
        self.state["fail_tcp"] = {("9.9.9.9", "8.8.8.8")}
        rm_bad = rc.dispatch("tunnels.cascade.jump.plan", {"operationId": op_id, "jumpUuid": None},
                             directory=self.dir, panel_factory=lambda: self.panel,
                             remote_factory=self.rf, experimental=True)
        self.assertEqual(rm_bad["status"], "error")
        self.assertIn("прервало бы каскад", rm_bad["message"])

        # Direct works again -> remove jump succeeds
        self.state["fail_tcp"] = set()
        rm_plan = rc.dispatch("tunnels.cascade.jump.plan", {"operationId": op_id, "jumpUuid": None},
                              directory=self.dir, panel_factory=lambda: self.panel,
                              remote_factory=self.rf, experimental=True)
        self.assertEqual(rm_plan["status"], "ok")
        rm_apply = rc.dispatch("tunnels.cascade.jump.apply", {"planId": rm_plan["planId"]},
                               directory=self.dir, panel_factory=lambda: self.panel,
                               remote_factory=self.rf, backup_create=self.backup_ok, experimental=True)
        self.assertEqual(rm_apply["status"], "ok")
        self.assertNotIn(jcomment, self.state["jump_keys"].get("2.2.2.2", {}))
        self.assertNotIn("ProxyCommand=", self.state["exit_unit_text"][op_id])
        self.assertEqual(self.state["entry_source"][op_id], "9.9.9.9")
        self.assertIsNone(self.panel.host(res["hostUuid"])["serverDescription"])

    def test_change_jump_rollback_on_probe_failure_and_foreign_note(self):
        p = rc.dispatch("tunnels.cascade.plan", self.base_payload(JUMP_A_UUID),
                        directory=self.dir, panel_factory=lambda: self.panel,
                        remote_factory=self.rf, experimental=True)
        res = rc.dispatch("tunnels.cascade.apply", {"planId": p["planId"]},
                          directory=self.dir, panel_factory=lambda: self.panel,
                          remote_factory=self.rf, backup_create=self.backup_ok, experimental=True)
        op_id = res["operationId"]
        jcomment = rc.jump_comment(op_id)

        # Probe fails during switch Jump A -> Jump B -> rollback to Jump A
        jp = rc.dispatch("tunnels.cascade.jump.plan", {"operationId": op_id, "jumpUuid": JUMP_B_UUID},
                         directory=self.dir, panel_factory=lambda: self.panel,
                         remote_factory=self.rf, experimental=True)
        self.state["fail_probe"] = True
        jr = rc.dispatch("tunnels.cascade.jump.apply", {"planId": jp["planId"]},
                         directory=self.dir, panel_factory=lambda: self.panel,
                         remote_factory=self.rf, backup_create=self.backup_ok, experimental=True)
        self.assertEqual(jr["status"], "error")
        self.assertEqual(jr["rollback"], "complete")
        self.assertIn(jcomment, self.state["jump_keys"]["1.1.1.1"])
        self.assertNotIn(jcomment, self.state["jump_keys"].get("2.2.2.2", {}))
        self.assertEqual(self.state["entry_source"][op_id], "1.1.1.1")

        # Foreign host note edit is preserved (intervention_required)
        self.state["fail_probe"] = False
        self.panel.hs[res["hostUuid"]]["serverDescription"] = "Моя ручная заметка"
        jp2 = rc.dispatch("tunnels.cascade.jump.plan", {"operationId": op_id, "jumpUuid": JUMP_B_UUID},
                          directory=self.dir, panel_factory=lambda: self.panel,
                          remote_factory=self.rf, experimental=True)
        jr2 = rc.dispatch("tunnels.cascade.jump.apply", {"planId": jp2["planId"]},
                          directory=self.dir, panel_factory=lambda: self.panel,
                          remote_factory=self.rf, backup_create=self.backup_ok, experimental=True)
        self.assertEqual(jr2["status"], "intervention_required")
        self.assertEqual(jr2["hostNoteStatus"], "intervention_required")
        self.assertEqual(self.panel.host(res["hostUuid"])["serverDescription"], "Моя ручная заметка")

    def test_create_rollback_removes_jump_key(self):
        p = rc.dispatch("tunnels.cascade.plan", self.base_payload(JUMP_A_UUID),
                        directory=self.dir, panel_factory=lambda: self.panel,
                        remote_factory=self.rf, experimental=True)
        self.state["fail_probe"] = True
        res = rc.dispatch("tunnels.cascade.apply", {"planId": p["planId"]},
                          directory=self.dir, panel_factory=lambda: self.panel,
                          remote_factory=self.rf, backup_create=self.backup_ok, experimental=True)
        self.assertEqual(res["status"], "error")
        self.assertEqual(res["rollback"], "complete")
        jcomment = rc.jump_comment(res["operationId"])
        self.assertNotIn(jcomment, self.state["jump_keys"].get("1.1.1.1", {}))


if __name__ == "__main__":
    unittest.main()
