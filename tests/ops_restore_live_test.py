from __future__ import annotations
import copy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from ops_restore_live import LiveAdapter, ROLES, NAMES, PORT_MAP, NET_NAME, PROJECT_DIR
import ops_restore_live as live
from ops_restore_ingress import IngressFence
from ops_restore_transaction import RestoreTransactionError
from ops_restore_stock_adapter import StockExternalAdapter
import ops_restore_entry as entry

IDS={r:str(i)*64 for i,r in enumerate(ROLES,1)}
NETWORK="a"*64
CFG={name:"a"*64 if name in (".env","docker-compose.yml","nginx.conf") else None for name in (".env","docker-compose.yml","docker-compose.override.yml","docker-compose.override.yaml","nginx.conf","Caddyfile")}
PTR_ID="rwx-20261227T221100Z-"+"a"*12+".tar.gz"
INPUT={"backupId":PTR_ID,"archiveSha256":"a"*64,"dumpSha256":"b"*64,"runId":"b"*16}

class FakePG:
    def __init__(self,id,role,database):
        self.container_id=id;self.role=role;self.database=database
    def oid(self,name):return 10000
    def sessions(self,name):return 0

class FakeHost:
    def __init__(self,socket=True):
        self.events=[]
        self.redis={i:{} for i in range(16)}
        self.table=None
        self.bad_fence=False
        self.nft_chains_first=False
        self.nft_reverse_rule_order=False
        self.nft_duplicate_chain=False
        self.container={}
        cacheenv={"REDIS_SOCKET":"/var/run/valkey/valkey.sock","REDIS_DB":"1"} if socket else {"REDIS_HOST":"remnawave-redis","REDIS_PORT":"6379","REDIS_DB":"0"}
        for r,cid in IDS.items():
            env={"database":{"POSTGRES_USER":"postgres","POSTGRES_DB":"postgres"},"cache":{},
                 "application":{"DATABASE_URL":"postgresql://postgres:private-fixture@remnawave-db:5432/postgres",**cacheenv},
                 "subscription":{"REMNAWAVE_PANEL_URL":"http://remnawave:3000","APP_PORT":"3010"},"ingress":{}}[r]
            self.container[cid]={"Id":cid,"Image":"sha256:"+cid,"Name":"/"+NAMES[r],
                "Config":{"Env":[k+"="+v for k,v in env.items()],
                          "Labels":{"com.docker.compose.project":"remnawave","com.docker.compose.project.working_dir":PROJECT_DIR,
                                    "com.docker.compose.service":NAMES[r],"com.docker.compose.oneoff":"False"}},
                "HostConfig":{"NetworkMode":"host" if r=="ingress" else NET_NAME,"PortBindings":copy.deepcopy(PORT_MAP[r]),
                              "RestartPolicy":{"Name":"always","MaximumRetryCount":0}},
                "NetworkSettings":{"Networks":{"host":{}} if r=="ingress" else {NET_NAME:{"NetworkID":NETWORK}}},
                "State":{"Running":True,"Health":{"Status":"healthy"}},"Mounts":[]}
        self.network={"Id":NETWORK,"Name":NET_NAME,"Driver":"bridge","Scope":"local","EnableIPv6":False,"Internal":False,
            "Options":{},"Labels":{"com.docker.compose.project":"remnawave","com.docker.compose.network":NET_NAME},
            "IPAM":{"Config":[{"Subnet":"172.18.0.0/16","Gateway":"172.18.0.1"}]},
            "Containers":{IDS[r]:{} for r in ROLES if r!="ingress"}}
        self.container[IDS["application"]]["Mounts"].append({"Type":"bind","Source":str(live.SEED_GUARD_DIR),"Destination":str(live.SEED_GUARD_TARGET),"RW":False})
        self.volumes={}
        self.members={}
        self.add_volume("db-data","/var/lib/postgresql",["database"])
        self.add_volume("cache-data","/data",["cache"])
        if socket:self.add_volume("cache-socket","/var/run/valkey",["cache","application"])
    def add_volume(self,name,dest,roles):
        source="/var/lib/docker/volumes/"+name+"/_data"
        self.volumes[name]={"Name":name,"Driver":"local","Scope":"local","Options":{},"Mountpoint":source}
        self.members[name]={IDS[r] for r in roles}
        for r in roles:self.container[IDS[r]]["Mounts"].append({"Type":"volume","Name":name,"Destination":dest,"Source":source,"RW":True})
    def role(self,id):return next(r for r,v in IDS.items() if v==id)
    def __call__(self,argv,**kwargs):
        if argv[0]=="nft":
            args=argv[1:]
            if args==["-j","list","tables"]:
                return json.dumps({"nftables":[] if self.table is None else [self.table[0]]})
            if args[:4]==["-j","list","table","inet"]:
                data=copy.deepcopy(self.table)
                if self.bad_fence:data[-1]["rule"]["expr"]=[]
                if self.nft_chains_first:
                    data=[x for x in data if "rule" not in x]+[x for x in data if "rule" in x]
                if self.nft_reverse_rule_order:
                    indexes=[i for i,x in enumerate(data) if "rule" in x and x["rule"]["chain"]=="output"]
                    data[indexes[0]],data[indexes[1]]=data[indexes[1]],data[indexes[0]]
                if self.nft_duplicate_chain:
                    data.append(copy.deepcopy(next(x for x in data if "chain" in x)))
                return json.dumps({"nftables":[{"metainfo":{}},*data]})
            if args==["-j","-c","-f","-"]:
                self.events.append("fence-check");return ""
            if args==["-j","-f","-"]:
                self.table=[x["add"] for x in json.loads(kwargs["input_bytes"])["nftables"]]
                self.events.append("fence-install");return ""
            if args[:3]==["delete","table","inet"]:
                self.events.append("fence-release");self.table=None;return ""
            raise AssertionError(argv)
        if argv[0]=="ip":
            bridge="br-"+NETWORK[:12]
            if argv==["ip","-j","-d","link","show","dev",bridge]:
                return json.dumps([{"ifname":bridge,"linkinfo":{"info_kind":"bridge"}}])
            if argv==["ip","-j","address","show","dev",bridge]:
                return json.dumps([{"ifname":bridge,"addr_info":[{"family":"inet","local":"172.18.0.1","prefixlen":16}]}])
            raise AssertionError(argv)
        if argv[0]=="findmnt":
            return "ext4"
        if argv[0]=="curl":
            self.events.append("host-health");return "OK"
        assert argv[0]=="docker",argv
        args=argv[1:]
        if args[:3]==["inspect","--type","network"]:return json.dumps([self.network])
        if args[:3]==["inspect","--type","container"]:
            key=args[3]
            if key in NAMES.values(): key=IDS[next(k for k,v in NAMES.items() if v==key)]
            return json.dumps([self.container[key]])
        if args[:2]==["image","inspect"]:return live.IMAGE_VALUE
        if args[:2]==["volume","inspect"]:return json.dumps([self.volumes[args[2]]])
        if args==["info","--format","{{.DockerRootDir}}"]:return "/var/lib/docker"
        if args[:3]==["ps","-aq","--no-trunc"]:
            if len(args)==3:items=self.container.keys()
            elif args[-1].startswith("volume="):items=self.members[args[-1].split("=",1)[1]]
            elif args[-1].startswith("label="):items=IDS.values()
            elif args[-1].startswith("network="):items=self.network["Containers"]
            else:raise AssertionError(argv)
            return "\n".join(items)+"\n"
        if args[:2]==["update","--restart"]:
            policy,id=args[2:]
            self.container[id]["HostConfig"]["RestartPolicy"]["Name"]=policy
            self.events.append("restart:"+self.role(id)+":"+policy);return ""
        if args[0] in ("start","stop"):
            id=args[-1]
            self.container[id]["State"]["Running"]=args[0]=="start"
            self.events.append(args[0]+":"+self.role(id));return ""
        if args[0]=="exec":
            if args[2]=="valkey-cli":
                if args[-3:]==["CONFIG","GET","dir"]:return "dir\n/data"
                if args[-3:]==["CONFIG","GET","dbfilename"]:return "dbfilename\ndump.rdb"
                i=args.index("-n");index=int(args[i+1]);cmd=args[i+2:]
                if cmd[0]=="DBSIZE":return str(len(self.redis[index]))
                if cmd[0]=="GET":return self.redis[index].get(cmd[1],"")
                if cmd[0]=="SET":
                    if cmd[1] in self.redis[index]:return ""
                    self.redis[index][cmd[1]]=cmd[2];return "OK"
                if args[-2:]==["CLIENT","LIST"]:return "id=1 addr=fixture"
                if args[-2:]==["INFO","replication"]:return "role:master"
                if args[-2:]==["INFO","cluster"]:return "cluster_enabled:0"
                if args[-2:]==["INFO","memory"]:return "used_memory:1024"
                raise AssertionError(argv)
            self.events.append("exec:"+self.role(args[1])+":"+args[2]);return "OK"
        raise AssertionError(argv)

class LiveTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.work=Path(self.temp.name)
        self.dump=self.work/"database.dump";self.dump.write_bytes(b"fixture");self.dump.chmod(0o600)
        self.guard_dir=self.work/"seed-guard";self.guard_dir.mkdir(mode=0o700)
        self.guard_dir_patch=patch.object(live,"SEED_GUARD_DIR",self.guard_dir);self.guard_dir_patch.start()
        self.config=patch.object(LiveAdapter,"_live_digests",return_value=CFG)
        self.size=patch("ops_restore_live.backup._db_size",return_value=1)
        self.disk=patch.object(LiveAdapter,"_disk_info",return_value=(1,3*1024**3))
        self.config.start();self.size.start();self.disk.start()
    def tearDown(self):
        self.config.stop();self.size.stop();self.disk.stop();self.guard_dir_patch.stop();self.temp.cleanup()
    def make(self,fake):
        adapter=LiveAdapter(workdir=self.work,dump=self.dump,config_digests=CFG,input_identity=INPUT,run_command=fake,pg_factory=FakePG,measure=lambda *_:1)
        adapter.bind_operation("c"*16,{})
        return adapter
    def test_preflight_supports_installer_unix_socket_db1(self):
        fake=FakeHost()
        adapter=self.make(fake);context=adapter.preflight()
        self.assertEqual(context["installation"]["database"],{"role":"postgres","name":"postgres"})
        self.assertEqual((adapter.pg.container_id,adapter.pg.role,adapter.pg.database),(IDS["database"],"postgres","postgres"))
        self.assertEqual(context["installation"]["cache"],{"index":1,"spare":15,"socket":True})
        self.assertEqual(context["input"],INPUT)
        self.assertFalse(fake.events)
    def test_custom_bound_database_role_not_shadowed_by_last_service(self):
        fake=FakeHost()
        fake.container[IDS["database"]]["Config"]["Env"]=["POSTGRES_USER=restore_owner","POSTGRES_DB=panel_database"]
        app=fake.container[IDS["application"]]["Config"]["Env"]
        app[0]="DATABASE_URL=postgresql://restore_owner:private-fixture@remnawave-db:5432/panel_database"
        adapter=self.make(fake);ctx=adapter.preflight()
        expected={"role":"restore_owner","name":"panel_database"}
        self.assertEqual(ctx["installation"]["database"],expected)
        self.assertEqual((adapter.pg.container_id,adapter.pg.role,adapter.pg.database),(IDS["database"],"restore_owner","panel_database"))
        # Every later re-bind must use the exact same DB identity, including
        # the persistent guard mount traversal over all five service roles.
        adapter.stop_ingress_then_writers(ctx)
        self.assertEqual(adapter._inventory()[0]["database"],expected)
        self.assertEqual((adapter.pg.container_id,adapter.pg.role,adapter.pg.database),(IDS["database"],"restore_owner","panel_database"))
    def test_mismatched_application_database_role_refused(self):
        fake=FakeHost()
        fake.container[IDS["database"]]["Config"]["Env"]=["POSTGRES_USER=restore_owner","POSTGRES_DB=postgres"]
        with self.assertRaisesRegex(RestoreTransactionError,"external_database_not_supported"):
            self.make(fake).preflight()
        self.assertFalse(fake.events)
    def test_tcp_db0_supported_if_dedicated(self):
        fake=FakeHost(socket=False)
        context=self.make(fake).preflight()
        self.assertEqual(context["installation"]["cache"],{"index":0,"spare":15,"socket":False})
    def test_quiesce_order_all_restart_disabled_before_first_stop(self):
        fake=FakeHost();a=self.make(fake);ctx=a.preflight()
        a.stop_ingress_then_writers(ctx)
        self.assertEqual(fake.events,["fence-check","fence-install",*["restart:"+r+":no" for r in ("ingress","subscription","application","database","cache")],
                                  "stop:ingress","stop:subscription","stop:application"])
        a.assert_writers_quiesced(ctx)
        self.assertTrue(a._running("database"));self.assertTrue(a._running("cache"))
    def test_reboot_reinstalls_fence_before_starting_any_data_service(self):
        fake=FakeHost();a=self.make(fake);ctx=a.preflight()
        for o in fake.container.values():
            o["State"]["Running"]=False
            o["HostConfig"]["RestartPolicy"]["Name"]="no"
        fake.events.clear();fake.table=None
        a.verify_recovery_context(ctx,{"stagedOid":20000,"phase":"database_cutover_intent","cacheToken":"c"*16})
        with patch.object(LiveAdapter,"_boot_id",return_value="00000000-0000-0000-0000-000000000000"):
            a.stop_ingress_then_writers(ctx)
        self.assertEqual(fake.events,["fence-check","fence-install","start:database","start:cache"])
        a.assert_writers_quiesced(ctx)
    def test_seed_guard_mount_must_be_distinct_durable_and_exclusive(self):
        for what in ("legacy_target","writable","sibling_access","external_access","volatile"):
            fake=FakeHost()
            app=fake.container[IDS["application"]]
            guard=app["Mounts"][0]
            if what=="legacy_target":guard["Destination"]="/run/remnawave-maintenance"
            elif what=="writable":guard["RW"]=True
            elif what=="sibling_access":fake.container[IDS["cache"]]["Mounts"].append({"Type":"bind","Source":str(self.guard_dir),"Destination":"/control","RW":True})
            elif what=="external_access":
                outsider="e"*64
                fake.container[outsider]={"Id":outsider,"HostConfig":{},"Mounts":[{"Source":str(self.guard_dir.parent),"Type":"bind","RW":True}]}
            def runner(argv,**kwargs):
                if what=="volatile" and argv[0]=="findmnt":return "tmpfs"
                return fake(argv,**kwargs)
            a=self.make(fake);a.run=runner
            with self.assertRaisesRegex(RestoreTransactionError,"restore_seed_guard_readonly_mount_missing|unexpected_restore_seed_guard_access|unexpected_external_data_access|restore_seed_guard_storage_not_verified"):
                a.preflight()
            self.assertFalse(fake.events)
    def test_postcommit_missing_fence_mixed_policy_refuses_without_mutation(self):
        fake=FakeHost();a=self.make(fake);ctx=a.preflight()
        a.stop_ingress_then_writers(ctx)
        # Reboot or manual fence loss during partial restart-policy release.
        fake.table=None
        fake.container[IDS["database"]]["HostConfig"]["RestartPolicy"]["Name"]="always"
        fake.events.clear();a.verify_recovery_context(ctx,{"phase":"cutover_committed","cacheToken":"c"*16,"stagedOid":10000})
        with patch.object(LiveAdapter,"_boot_id",return_value="00000000-0000-0000-0000-000000000000"):
            with self.assertRaisesRegex(RestoreTransactionError,"committed_ingress_state_requires_manual_review"):
                a._recheck_after_committed_crash(ctx,10000)
        self.assertFalse(fake.events)
    def test_postcommit_all_down_reboot_reinstalls_fence_before_data_start(self):
        fake=FakeHost();a=self.make(fake);ctx=a.preflight()
        for o in fake.container.values():
            o["State"]["Running"]=False;o["HostConfig"]["RestartPolicy"]["Name"]="no"
        fake.events.clear();fake.table=None
        a.verify_recovery_context(ctx,{"phase":"cutover_committed","cacheToken":"c"*16,"stagedOid":10000})
        with patch.object(LiveAdapter,"_boot_id",return_value="00000000-0000-0000-0000-000000000000"),patch.object(a,"start_writers_without_ingress") as start,patch.object(a,"_verify_app") as health:
            a._recheck_after_committed_crash(ctx,10000)
        self.assertEqual(fake.events,["fence-check","fence-install","start:database","start:cache"])
        start.assert_called_once_with(ctx);health.assert_called_once_with(ctx,10000)
    def test_postcommit_no_fence_same_boot_all_down_refuses(self):
        fake=FakeHost();a=self.make(fake);ctx=a.preflight()
        for o in fake.container.values():
            o["State"]["Running"]=False;o["HostConfig"]["RestartPolicy"]["Name"]="no"
        a.verify_recovery_context(ctx,{"phase":"cutover_committed","cacheToken":"c"*16,"stagedOid":10000})
        with self.assertRaisesRegex(RestoreTransactionError,"committed_ingress_state_requires_manual_review"):
            a._recheck_after_committed_crash(ctx,10000)
        self.assertFalse(fake.events)
    def test_same_boot_fence_loss_after_possible_cutover_requires_manual_review(self):
        fake=FakeHost();a=self.make(fake);ctx=a.preflight()
        a.stop_ingress_then_writers(ctx);a.mutation_attempted=True
        fake.table=None
        with self.assertRaisesRegex(RestoreTransactionError,"restore_fence_lost_possible_external_writes"):
            a.stop_ingress_then_writers(ctx)
        self.assertTrue((self.work/"external-write-risk").exists())
        self.assertFalse(any(o["State"]["Running"] for o in fake.container.values()))
        # A later recovery remains blocked even though fence recreated and
        # all services are stopped: candidate may carry real new user writes.
        renewed=self.make(fake)
        with self.assertRaisesRegex(RestoreTransactionError,"restore_fence_lost_possible_external_writes"):
            renewed.verify_recovery_context(ctx,{"stagedOid":20000,"phase":"recovery_required","databaseCutoverAttempted":True})
    def test_unexpected_precommit_app_running_refused(self):
        fake=FakeHost();a=self.make(fake);ctx=a.preflight();a.stop_ingress_then_writers(ctx)
        fake.container[IDS["application"]]["State"]["Running"]=True
        with self.assertRaisesRegex(RestoreTransactionError,"restore_app_unexpectedly_running"):
            a._guarded_seed_start(ctx)
        self.assertFalse((self.guard_dir/"restore-cache-seed.json").exists())
    def test_original_missing_markers_after_possible_cutover_refused(self):
        fake=FakeHost();a=self.make(fake);ctx=a.preflight();a.stop_ingress_then_writers(ctx)
        a.mutation_attempted=True
        with self.assertRaisesRegex(RestoreTransactionError,"restore_seed_guard_cache_mapping_changed"):
            a._expected_seed_mapping(ctx,ctx["originalOid"])
    def test_committed_healthy_open_ingress_is_idempotent(self):
        fake=FakeHost();a=self.make(fake);ctx=a.preflight()
        a.open_ingress(ctx)
        self.assertEqual(fake.events,["host-health"])
    def test_unknown_project_member_rejected_before_mutation(self):
        fake=FakeHost();a=self.make(fake);ctx=a.preflight()
        fake.network["Containers"]["e"*64]={}
        with self.assertRaisesRegex(RestoreTransactionError,"unexpected_project_network_member"):
            a.stop_ingress_then_writers(ctx)
        self.assertFalse(fake.events)
    def test_wrong_public_binding_rejected(self):
        fake=FakeHost()
        fake.container[IDS["database"]]["HostConfig"]["PortBindings"]["5432/tcp"][0]["HostIp"]="0.0.0.0"
        with self.assertRaisesRegex(RestoreTransactionError,"unexpected_published_ports"):self.make(fake).preflight()
        self.assertFalse(fake.events)
    def test_disk_reserve_measured_on_actual_data_mount(self):
        fake=FakeHost()
        def info(path):
            if str(path).endswith("/db-data/_data"):return (2,1)
            return (1,3*1024**3)
        with patch.object(LiveAdapter,"_disk_info",side_effect=info):
            with self.assertRaisesRegex(RestoreTransactionError,"insufficient_restore_space"):
                self.make(fake).preflight()
        self.assertFalse(fake.events)
    def test_dump_expansion_refused_before_any_mutation(self):
        fake=FakeHost();a=self.make(fake);a.measure=lambda *_:2*1024**3
        with self.assertRaisesRegex(RestoreTransactionError,"invalid_restore_space_estimate"):a.preflight()
        self.assertFalse(fake.events)
    def test_stock_topology_only_in_separate_unreleased_adapter(self):
        fake=FakeHost()
        fake.container[IDS["cache"]]["Mounts"]=[m for m in fake.container[IDS["cache"]]["Mounts"] if m["Destination"]!="/data"]
        with self.assertRaisesRegex(RestoreTransactionError,"nonpersistent_restore_volume"):self.make(fake).preflight()
        stock=StockExternalAdapter(workdir=self.work,dump=self.dump,config_digests=CFG,input_identity=INPUT,
            run_command=fake,pg_factory=FakePG,measure=lambda *_:1,qualification_only=True)
        snapshot,_,_=stock._inventory()
        self.assertTrue(snapshot["cache"]["externalSnapshotRequired"])
        self.assertEqual(snapshot["cacheLayerRoot"],"/var/lib/docker")
        self.assertNotIn("cache",snapshot["volumes"])
        with self.assertRaisesRegex(RestoreTransactionError,"stock_cache_external_restore_not_qualified"):stock.preflight()
        with self.assertRaisesRegex(RestoreTransactionError,"stock_cache_external_restore_not_qualified"):stock._set_running("cache",False)
        self.assertFalse(fake.events)
    def test_nonpersistent_or_shared_cache_rejected(self):
        for mutation in ("nonpersistent","shared"):
            fake=FakeHost()
            if mutation=="nonpersistent":fake.container[IDS["cache"]]["Mounts"][0]["Type"]="tmpfs"
            else:fake.members["cache-data"].add("e"*64)
            with self.assertRaisesRegex(RestoreTransactionError,"nonpersistent_restore_volume|shared_database_or_cache_volume"):
                self.make(fake).preflight()
    def test_config_changed_refuses_mutation(self):
        fake=FakeHost();a=self.make(fake);ctx=a.preflight()
        with patch.object(LiveAdapter,"_live_digests",return_value={**CFG,".env":"b"*64}):
            with self.assertRaisesRegex(RestoreTransactionError,"installation_changed"):
                a.stop_ingress_then_writers(ctx)
        self.assertFalse(fake.events)
    def test_broken_fence_prevents_restore_data_mutation(self):
        fake=FakeHost();a=self.make(fake);ctx=a.preflight()
        a.stop_ingress_then_writers(ctx)
        fake.bad_fence=True
        with self.assertRaisesRegex(RestoreTransactionError,"fence_rules_not_verified"):
            a.assert_writers_quiesced(ctx)
        self.assertNotIn("fence-release",fake.events)
    def test_open_ingress_restores_exact_restart_policies_then_releases(self):
        fake=FakeHost();fake.container[IDS["subscription"]]["HostConfig"]["RestartPolicy"]["Name"]="unless-stopped"
        a=self.make(fake);ctx=a.preflight();a.stop_ingress_then_writers(ctx);a.start_writers_without_ingress(ctx)
        a.verify_candidate_health(ctx,10000)
        before=len(fake.events);a.open_ingress(ctx);a.verify_ingress(ctx)
        self.assertEqual(fake.events[before:],["start:ingress","exec:ingress:nginx", "restart:database:always","restart:cache:always",
            "restart:application:always","restart:subscription:unless-stopped","restart:ingress:always","fence-release","host-health"])

class FenceTests(unittest.TestCase):
    def test_rules_cover_local_ports_direct_subnet_and_bridge_crossing(self):
        fake=FakeHost();f=IngressFence(run=fake,name="rwx_restore_"+"c"*16,bridge="br-"+NETWORK[:12],subnet="172.18.0.0/16")
        f.ensure();self.assertTrue(f.verify())
        # Exact expected target ports and rules, no other host service ports.
        self.assertEqual({x["match"]["right"] for r in f.rules()["output"] for x in r if "match" in x and x["match"]["left"]=={"payload":{"protocol":"tcp","field":"dport"}}},{3000,3001,3010,6767})
        self.assertEqual(len(f.rules()["forward"]),4)
        self.assertEqual(len(f.rules()["input"]),2)
        f.release();self.assertIsNone(fake.table)
    def test_real_nft_v1_0_9_chain_declarations_first_is_semantically_equal(self):
        fake=FakeHost();fake.nft_chains_first=True
        f=IngressFence(run=fake,name="rwx_restore_"+"c"*16,bridge="br-"+NETWORK[:12],subnet="172.18.0.0/16")
        f.ensure();self.assertTrue(f.verify());f.release()
    def test_per_chain_reordering_and_duplicate_chain_still_rejected(self):
        for flag in ("nft_reverse_rule_order","nft_duplicate_chain"):
            fake=FakeHost();f=IngressFence(run=fake,name="rwx_restore_"+"c"*16,bridge="br-"+NETWORK[:12],subnet="172.18.0.0/16")
            f.ensure();setattr(fake,flag,True)
            with self.assertRaisesRegex(RestoreTransactionError,"fence_rules_not_verified"):f.verify()
            with self.assertRaisesRegex(RestoreTransactionError,"fence_rules_not_verified"):f.release()
            self.assertNotIn("fence-release",fake.events)
    def test_never_release_unknown_rule_mapping(self):
        fake=FakeHost();f=IngressFence(run=fake,name="rwx_restore_"+"c"*16,bridge="br-"+NETWORK[:12],subnet="172.18.0.0/16")
        f.ensure();fake.bad_fence=True
        with self.assertRaisesRegex(RestoreTransactionError,"fence_rules_not_verified"):f.release()
        self.assertNotIn("fence-release",fake.events)

class EntryTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.root=Path(self.temp.name)
    def tearDown(self):self.temp.cleanup()
    def _pointer(self):
        root=entry._root(self.root);work=root/INPUT["runId"];work.mkdir(mode=0o700)
        entry._write_json(root/"active.json",{"version":1,"runId":INPUT["runId"],"backupId":PTR_ID,"archiveSha256":"a"*64,"inputAborted":False})
        return work
    def test_release_gate_disables_write_dispatch_and_mutation(self):
        self.assertFalse(entry.SUPPORTED)
        self.assertFalse(entry.status(self.root)["applyEnabled"])
        with self.assertRaisesRegex(RestoreTransactionError,"restore_apply_not_enabled"):entry.apply(PTR_ID,"a"*64,self.root)
        self.assertFalse((self.root/"restore").exists())
    def test_shared_maintenance_lock_conflicts_with_exclusive_restore(self):
        with entry.non_restore_guard(self.root):
            with self.assertRaisesRegex(RestoreTransactionError,"restore_or_maintenance_operation_busy"):
                with entry._lock(self.root,True):pass
    def test_unfinished_restore_blocks_all_nonrestore_operations(self):
        self._pointer()
        self.assertTrue(entry.maintenance_blocked(self.root))
        with self.assertRaisesRegex(RestoreTransactionError,"unfinished_restore_blocks_maintenance"):
            with entry.non_restore_guard(self.root):pass
        self.assertTrue(entry.status(self.root)["recoveryRequired"])
    def test_recovery_before_journal_retains_input_without_mutation(self):
        self._pointer()
        self.assertEqual(entry.recover(self.root)["reason"],"original_untouched_input_retained")
        self.assertFalse(entry.maintenance_blocked(self.root))
        self.assertEqual(entry.status(self.root)["lastRestorePhase"],"input_aborted")
    def _managed_archive(self):
        panel=self.root/"panel";panel.mkdir(mode=0o700)
        for name,body in ((".env",b"fixture=true"),("docker-compose.yml",b"services: {}")):
            path=panel/name;path.write_bytes(body);path.chmod(0o600)
        def dump_file(path):
            path.write_bytes(b"PGDMPsynthetic-fixture");path.chmod(0o600)
        from contextlib import ExitStack
        stack=ExitStack()
        stack.enter_context(patch.object(entry.backup,"PANEL_DIR",panel))
        stack.enter_context(patch.object(entry.backup,"BACKUP_DIR",panel/"backup"/"panel-ops"))
        stack.enter_context(patch.object(entry.backup,"_db_size",return_value=1))
        stack.enter_context(patch.object(entry.backup,"_dump_database",side_effect=dump_file))
        stack.enter_context(patch.object(entry.planner,"_verify_toc",return_value={"samePostgresMajor":True}))
        self.addCleanup(stack.close)
        managed=entry.backup._create_backup()["backup"]
        work=self.root/INPUT["runId"];work.mkdir(mode=0o700)
        return managed,work,panel
    def test_verified_input_uses_real_managed_archive_writer_and_retains_source(self):
        managed,work,_=self._managed_archive()
        dump,configs,manifest=entry._copy_verified_input(managed["id"],managed["sha256"],work)
        self.assertEqual(dump.read_bytes(),b"PGDMPsynthetic-fixture")
        self.assertEqual(hashlib.sha256((work/"source.tar.gz").read_bytes()).hexdigest(),managed["sha256"])
        self.assertEqual(entry._read_json(work/"verified-input.json"),manifest)
        self.assertEqual(configs[".env"],hashlib.sha256(b"fixture=true").hexdigest())
    def test_fresh_archive_digest_must_match_confirmed_plan(self):
        managed,work,_=self._managed_archive()
        with self.assertRaisesRegex(RestoreTransactionError,"restore_plan_digest_changed"):
            entry._copy_verified_input(managed["id"],"0"*64,work)
        self.assertFalse((work/"source.tar.gz").exists())
    def test_changed_config_is_rejected_without_overwriting_current_file(self):
        managed,work,panel=self._managed_archive()
        (panel/".env").write_bytes(b"fixture=changed")
        with self.assertRaisesRegex(RestoreTransactionError,"restore_config_not_identical"):
            entry._copy_verified_input(managed["id"],managed["sha256"],work)
        self.assertEqual((panel/".env").read_bytes(),b"fixture=changed")
    def test_restore_plan_ticket_binds_digest_and_consumes_once(self):
        with patch.object(entry,"LIVE_RELEASE_VERIFIED",True),patch.object(entry,"availability",return_value={"applyEnabled":True}):
            token=entry.create_plan_ticket(PTR_ID,"a"*64,self.root)
        store=self.root/"restore"
        with self.assertRaisesRegex(RestoreTransactionError,"expired_or_changed"):
            entry._consume_ticket(store,token,PTR_ID,"b"*64)
        with entry._lock(self.root,True):
            entry._consume_ticket(store,token,PTR_ID,"a"*64)
        self.assertFalse((store/("plan-"+token+".json")).exists())
        self.assertTrue((store/("used-plan-"+token+".json")).is_file())
        with self.assertRaisesRegex(RestoreTransactionError,"already_used"):
            entry._consume_ticket(store,token,PTR_ID,"a"*64)
    def test_autorecovery_only_for_qualified_release_nonterminal_journal(self):
        work=self._pointer()
        with patch.object(entry,"recover",return_value={"status":"ok"}) as recover:
            self.assertIsNone(entry.auto_recover(self.root));recover.assert_not_called()
            with patch.object(entry,"LIVE_RELEASE_VERIFIED",True):
                self.assertEqual(entry.auto_recover(self.root),{"status":"ok"})
                recover.assert_called_once_with(self.root)
                (work/"external-write-risk").write_text("risk")
                recover.reset_mock()
                self.assertIsNone(entry.auto_recover(self.root));recover.assert_not_called()
    def _v2_pointer(self,plan_id,run_id,aborted=False):
        root=entry._root(self.root);work=root/run_id;work.mkdir(mode=0o700)
        ptr={"version":2,"runId":run_id,"backupId":PTR_ID,"archiveSha256":"a"*64,"inputAborted":aborted,"restorePlanId":plan_id}
        entry._write_operation(root,ptr)
        return root,work,ptr
    def test_historical_plan_status_never_confuses_new_active_restore(self):
        old="b"*16;new="c"*16
        self._v2_pointer(old,"d"*16,aborted=True)
        self._v2_pointer(new,"e"*16)
        status=entry.status(self.root,plan_id=old)
        self.assertEqual(status["restorePlanId"],old)
        self.assertEqual(status["lastRestorePhase"],"input_aborted")
        self.assertFalse(status["activeOperation"])
        status=entry.status(self.root,plan_id=new)
        self.assertEqual(status["lastRestorePhase"],"preparing_input")
        self.assertTrue(status["activeOperation"])
        self.assertTrue(status["recoveryRequired"])
    def test_unknown_consumed_ticket_never_reports_other_operation(self):
        old="b"*16;new="c"*16
        root,_,_=self._v2_pointer(new,"e"*16)
        entry._write_json(root/("used-plan-"+old+".json"),{"fixture":True})
        status=entry.status(self.root,plan_id=old)
        self.assertEqual(status["restorePlanId"],old)
        self.assertEqual(status["lastRestorePhase"],"submission_unknown")
        self.assertFalse(status["applyEnabled"])
        self.assertTrue(status["recoveryRequired"])
    def test_recover_stale_plan_refuses_active_new_operation(self):
        self._v2_pointer("c"*16,"e"*16)
        with self.assertRaisesRegex(RestoreTransactionError,"restore_recovery_plan_changed"):
            entry.recover(self.root,expected_plan_id="b"*16)
        self.assertTrue(entry.maintenance_blocked(self.root))
        result=entry.recover(self.root,expected_plan_id="c"*16)
        self.assertEqual(result["reason"],"original_untouched_input_retained")
        self.assertEqual(entry.status(self.root,plan_id="c"*16)["lastRestorePhase"],"input_aborted")
    def test_unsafe_pointer_fails_closed(self):
        self._pointer()
        (self.root/"restore"/"active.json").chmod(0o644)
        self.assertTrue(entry.maintenance_blocked(self.root))
        self.assertEqual(entry.status(self.root)["reason"],"restore_state_unreadable")

if __name__=="__main__":unittest.main()
