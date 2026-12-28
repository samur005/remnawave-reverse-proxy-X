import sys,unittest,os,subprocess,tempfile
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"src/modules"))
from ops_restore_postgres import PostgreSQL,LOCAL_AUTH_SHELL,normalized_schema,_PENDING_INDEX_ORIG,_PENDING_INDEX_RESTORED
class Tests(unittest.TestCase):
    def setUp(self):
        self.pg=PostgreSQL("a"*64,"postgres","remnawave");self.stage="rwx_stage_"+"b"*16;self.old="rwx_old_"+"b"*16;self.failed="rwx_failed_"+"b"*16
    def test_schema_normalization_only_exact_builtin_index(self):
        self.assertEqual(normalized_schema(_PENDING_INDEX_ORIG),normalized_schema(_PENDING_INDEX_RESTORED))
        self.assertNotEqual(normalized_schema(_PENDING_INDEX_ORIG),normalized_schema(_PENDING_INDEX_RESTORED.replace(b"LIMITED",b"DISABLED")))
        a=b"REVOKE ALL ON FUNCTION public.rwx_plain_recovery_admit(uuid,text) FROM PUBLIC;\n"
        self.assertNotEqual(normalized_schema(a+_PENDING_INDEX_ORIG),normalized_schema(_PENDING_INDEX_RESTORED))
    def test_ident(self):
        for name in ("template0","template1","db';DROP DATABASE db;--","-foo"):
            with self.assertRaises(ValueError):PostgreSQL("a"*64,"postgres",name)
        with self.assertRaises(ValueError):PostgreSQL("remnawave-db","postgres","remnawave")
    def test_postgres_maintenance_db(self):
        pg=PostgreSQL("a"*64,"postgres","postgres")
        with patch("ops_restore_postgres.planner._run_read_only",return_value=b"123") as run:
            self.assertEqual(pg.oid("postgres"),123)
            cmd=run.call_args.args[0]
            self.assertEqual(cmd[cmd.index("-d")+1],"template1")
    def test_fixed_container(self):
        with patch("ops_restore_postgres.planner._run_read_only",return_value=b"123") as run:
            self.assertEqual(self.pg.oid("remnawave"),123);cmd=run.call_args.args[0];self.assertEqual(cmd[:4],["docker","exec","-i","a"*64])
            self.assertEqual(cmd[4:10],["sh","-ceu",LOCAL_AUTH_SHELL,"rwx-pg-local","postgres","remnawave"])
            self.assertNotIn("-e",cmd[:4]);self.assertIn('exec "$tool" -h /var/run/postgresql -p 5432',LOCAL_AUTH_SHELL)
    def test_connection_override_wrong_target_role_and_prompt_refused(self):
        valid=["psql","-X","-w","-U","postgres","-d","postgres","-c","SELECT 1"]
        cases=[["sh","-c","bad"],valid+["-h","remote.example"],valid+["--host=evil"],valid+["-p","6543"],
            valid+["-d","other"],valid+["-W"],["psql","-U","postgres","-d","postgres"],
            ["psql","-w","-U","other","-d","postgres"],["psql","-w","-U","postgres","-d","other"],
            ["psql","-w","-U","postgres","-d","postgresql://remote/db"]]
        with patch("ops_restore_postgres.planner._run_read_only") as run:
            for argv in cases:
                with self.assertRaises(ValueError):self.pg._run(argv)
            run.assert_not_called()
    def test_dump_and_restore_use_same_bound_auth(self):
        valid=[["pg_dump","-w","-U","postgres","--schema-only","--dbname",self.stage],
               ["pg_restore","-w","-U","postgres","--exit-on-error","--single-transaction","--dbname",self.stage]]
        with patch("ops_restore_postgres.planner._run_read_only",return_value=b"") as run:
            for argv in valid:
                self.pg._run(argv)
                cmd=run.call_args.args[0]
                self.assertEqual(cmd[:10],["docker","exec","-i","a"*64,"sh","-ceu",LOCAL_AUTH_SHELL,"rwx-pg-local","postgres","remnawave"])
                self.assertEqual(cmd[10:],argv)
    def test_shell_credential_source_and_fixed_socket_actual_local_subprocess(self):
        # Exercise the actual fixed shell with a synthetic client, not
        # Docker/Postgres, and a quoted metacharacter-bearing fake password.
        with tempfile.TemporaryDirectory() as root:
            tool=Path(root)/"psql";marker=Path(root)/"invoked"
            tool.write_text("""#!/bin/sh
[ "$PGPASSWORD" = "$EXPECTED_PASSWORD" ] || exit 91
[ "$PGPASSFILE" = /dev/null ] || exit 92
[ -z "${PGHOST+x}${PGHOSTADDR+x}${PGPORT+x}${PGSERVICE+x}${PGSERVICEFILE+x}${PGOPTIONS+x}${PGDATABASE+x}${PGUSER+x}" ] || exit 93
[ "$1" = -h ] && [ "$2" = /var/run/postgresql ] && [ "$3" = -p ] && [ "$4" = 5432 ] || exit 94
[ "$5" = -w ] || exit 95
printf '%s' safe > "$TEST_MARKER"
printf '%s' 'credential_source_and_socket_ok'
""")
            tool.chmod(0o700)
            secret=r"synthetic:'quote; \ backslash $(not-a-command)"
            env={"PATH":root+":/usr/bin:/bin","POSTGRES_USER":"postgres","POSTGRES_DB":"remnawave","POSTGRES_PASSWORD":secret,
                 "EXPECTED_PASSWORD":secret,"TEST_MARKER":str(marker),"PGPASSWORD":"stale","PGPASSFILE":"/tmp/alternate",
                 "PGHOST":"remote","PGHOSTADDR":"192.0.2.1","PGPORT":"1234","PGSERVICE":"bad","PGSERVICEFILE":"/tmp/service",
                 "PGOPTIONS":"bad","PGDATABASE":"other","PGUSER":"other"}
            cmd=self.pg._command(["psql","-w","-U","postgres","-d","postgres"])
            self.assertFalse(any(secret in value for value in cmd))
            result=subprocess.run(cmd[4:],env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=5)
            self.assertEqual(result.returncode,0)
            self.assertEqual(result.stdout,b"credential_source_and_socket_ok")
            self.assertEqual(result.stderr,b"")
            self.assertTrue(marker.exists())
            marker.unlink()
            for change in ({"POSTGRES_USER":"other"},{"POSTGRES_DB":"other"},{"POSTGRES_PASSWORD":""},{"POSTGRES_PASSWORD":None},{"POSTGRES_PASSWORD_FILE":"/tmp/refused"}):
                bad={**env,**change};bad={k:v for k,v in bad.items() if v is not None}
                result=subprocess.run(cmd[4:],env=bad,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=5)
                self.assertEqual(result.returncode,78)
                self.assertEqual(result.stdout,b"")
                self.assertEqual(result.stderr,b"RWX local PostgreSQL credential source refused\n")
                self.assertFalse(marker.exists())
            self.assertNotIn(secret.encode(),result.stderr)
    def test_cutover_and_rollback(self):
        names={"remnawave":1,self.stage:2}
        def sql(statement):
            self.assertIn("BEGIN;",statement);self.assertIn("COMMIT",statement);self.assertNotIn("DROP",statement);self.assertNotIn("terminate",statement)
            if self.stage in statement:names[self.old]=names.pop("remnawave");names["remnawave"]=names.pop(self.stage)
            else:names[self.failed]=names.pop("remnawave");names["remnawave"]=names.pop(self.old)
        with patch.object(self.pg,"oid",side_effect=names.get),patch.object(self.pg,"sessions",return_value=0),patch.object(self.pg,"sql",side_effect=sql):
            self.pg.cutover(self.stage,2,self.old,1);self.assertEqual(names["remnawave"],2)
            self.pg.rollback(self.old,self.failed,1,2);self.assertEqual(names["remnawave"],1);self.assertEqual(names[self.failed],2)
    def test_active_sessions_and_wrong_oids_refuse(self):
        names={"remnawave":1,self.stage:2}
        with patch.object(self.pg,"oid",side_effect=names.get),patch.object(self.pg,"sessions",return_value=1),patch.object(self.pg,"sql") as sql:
            with self.assertRaises(ValueError):self.pg.cutover(self.stage,2,self.old,1)
            sql.assert_not_called()
        with patch.object(self.pg,"oid",side_effect=names.get),patch.object(self.pg,"sessions",return_value=0),patch.object(self.pg,"sql") as sql:
            with self.assertRaises(ValueError):self.pg.cutover(self.stage,999,self.old,1)
            sql.assert_not_called()
