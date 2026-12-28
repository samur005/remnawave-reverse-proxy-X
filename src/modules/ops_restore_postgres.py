"""Experimental fixed PostgreSQL cutover primitive. Never included in live API."""
import re,hashlib
import ops_backup_restore as planner
IDENT=re.compile(r"[a-z_][a-z0-9_]{0,62}\Z")
CONTAINER=re.compile(r"[a-f0-9]{64}\Z")
GENERATED=re.compile(r"rwx_(stage|old|failed)_[0-9a-f]{16}\Z")
# PostgreSQL official image provides POSTGRES_PASSWORD in its own container
# environment. Read it only inside that immutable container; never pull it
# into host process args, JSON, files, Docker exec -e arguments or logs.
# The same fixed Unix socket is used for every restore command. No credential
# files, alternate hosts, service definitions, prompt or auth fallback.
LOCAL_AUTH_SHELL = r"""set -eu
refuse() { printf '%s\n' 'RWX local PostgreSQL credential source refused' >&2; exit 78; }
[ "$#" -ge 3 ] || refuse
expected_role=$1
expected_original=$2
shift 2
[ "${POSTGRES_USER:-postgres}" = "$expected_role" ] || refuse
[ "${POSTGRES_DB:-postgres}" = "$expected_original" ] || refuse
[ -n "${POSTGRES_PASSWORD:-}" ] && [ -z "${POSTGRES_PASSWORD_FILE:-}" ] || refuse
unset PGPASSWORD PGPASSFILE PGHOST PGHOSTADDR PGPORT PGUSER PGDATABASE PGSERVICE PGSERVICEFILE PGOPTIONS
export PGPASSFILE=/dev/null
export PGPASSWORD="$POSTGRES_PASSWORD"
tool=$1
shift
case "$tool" in psql|pg_dump|pg_restore) ;; *) refuse ;; esac
exec "$tool" -h /var/run/postgresql -p 5432 "$@"
"""
TOOLS=frozenset({"psql","pg_dump","pg_restore"})

# PostgreSQL 17 reparses the built-in users_pending_expire_idx predicate
# into either of these two equivalent casts during a dump/restore. Only these
# exact statements are normalized; all ACLs and other schema text are compared.
_PENDING_INDEX_ORIG = b"CREATE INDEX users_pending_expire_idx ON public.users USING btree (expire_at) WHERE ((status)::text = ANY ((ARRAY['ACTIVE'::character varying, 'LIMITED'::character varying])::text[]));"
_PENDING_INDEX_RESTORED = b"CREATE INDEX users_pending_expire_idx ON public.users USING btree (expire_at) WHERE ((status)::text = ANY (ARRAY[('ACTIVE'::character varying)::text, ('LIMITED'::character varying)::text]));"
def normalized_schema(raw):
    raw=re.sub(rb"(?m)^\\(?:un)?restrict [A-Za-z0-9]+\r?\n",b"",raw)
    return b"\n".join(_PENDING_INDEX_ORIG if line==_PENDING_INDEX_RESTORED else line for line in raw.split(b"\n"))
def ident(value):
    if not isinstance(value,str) or not IDENT.fullmatch(value):raise ValueError("Unsupported database identifier")
    return '"'+value+'"'
def literal(value):ident(value);return "'"+value+"'"
class PostgreSQL:
    def __init__(self,container_id,role,database):
        if not isinstance(container_id,str) or not CONTAINER.fullmatch(container_id):raise ValueError("Invalid immutable container ID")
        ident(role);ident(database)
        if database in ("template0","template1") or GENERATED.fullmatch(database):raise ValueError("Unsupported original database")
        self.container_id,self.role,self.database=container_id,role,database
        self.maintenance_database="template1" if database=="postgres" else "postgres"
    def _command(self,argv):
        # The only callers are fixed primitives below. Defend the private
        # boundary as well: exact bound role, an admitted local target, no
        # alternate host/port/user flags, and never an interactive prompt.
        if not isinstance(argv,(list,tuple)) or not argv or any(not isinstance(x,str) for x in argv) or argv[0] not in TOOLS:
            raise ValueError("Invalid PostgreSQL restore command")
        args=list(argv)
        def one_arg(flags):
            positions=[i for i,x in enumerate(args) if x in flags]
            if len(positions)!=1 or positions[0]+1>=len(args):raise ValueError("Invalid PostgreSQL restore connection arguments")
            return args[positions[0]+1]
        if one_arg({"-U"})!=self.role or args.count("-w")!=1:
            raise ValueError("Invalid PostgreSQL restore connection role")
        target=one_arg({"-d","--dbname"})
        ident(target)
        if target not in {self.database,self.maintenance_database} and not GENERATED.fullmatch(target):
            raise ValueError("Invalid PostgreSQL restore target")
        for value in args[1:]:
            if (value.startswith(("-h","-p","--host","--port","--username","--dbname="))
                or (value.startswith("-U") and value!="-U") or (value.startswith("-d") and value!="-d")
                or value in {"-W","--password"}):
                raise ValueError("Invalid PostgreSQL restore connection override")
        return ["docker","exec","-i",self.container_id,"sh","-ceu",LOCAL_AUTH_SHELL,"rwx-pg-local",self.role,self.database,*args]

    def _run(self,argv,stdin=None,timeout=60,max_output=8*1024**2):
        return planner._run_read_only(self._command(argv),stdin,timeout=timeout,max_output=max_output)
    def sql(self,sql,database=None):
        database=self.maintenance_database if database is None else database
        ident(database)
        return self._run(["psql","-X","-w","-v","ON_ERROR_STOP=1","-U",self.role,"-d",database,"-At","-c",sql]).decode().strip()
    def oid(self,name):
        out=self.sql("SELECT oid FROM pg_database WHERE datname="+literal(name))
        if not out:return None
        if not out.isdecimal():raise ValueError("Invalid database OID")
        return int(out)
    def sessions(self,name):
        raw=self.sql("SELECT count(*) FROM pg_stat_activity WHERE datname="+literal(name))
        if not raw.isdecimal():raise ValueError("Invalid sessions")
        return int(raw)
    def schema_digest(self,name):
        ident(name)
        raw=self._run(["pg_dump","-w","-U",self.role,"--schema-only","--dbname",name])
        return hashlib.sha256(normalized_schema(raw)).hexdigest()
    def stage(self,stage,dump):
        if not GENERATED.fullmatch(stage) or not stage.startswith("rwx_stage_") or self.oid(stage) is not None:raise ValueError("Invalid staging DB")
        attributes=self.sql("SELECT json_build_object('encoding',pg_encoding_to_char(encoding),'collate',datcollate,'ctype',datctype,'provider',datlocprovider,'limit',datconnlimit,'locale',datlocale,'acl',datacl,'owner',pg_get_userbyid(datdba)) FROM pg_database WHERE datname="+literal(self.database))
        import json
        attrs=json.loads(attributes)
        if attrs["encoding"]!="UTF8" or attrs["provider"]!="c" or attrs["locale"] is not None or attrs["acl"] is not None or attrs["owner"]!=self.role or attrs["limit"]!=-1:
            raise ValueError("Unsupported database locale, ACL, owner or connection limit")
        for key in ("collate","ctype"):
            if not isinstance(attrs[key],str) or not re.fullmatch(r"[a-zA-Z0-9_.@-]{1,63}",attrs[key]):raise ValueError("Unsupported locale")
        self.sql("CREATE DATABASE "+ident(stage)+" TEMPLATE template0 OWNER "+ident(self.role)+" ENCODING 'UTF8' LOCALE_PROVIDER libc LC_COLLATE '"+attrs["collate"]+"' LC_CTYPE '"+attrs["ctype"]+"'")
        with dump.open("rb") as stream:self._run(["pg_restore","-w","-U",self.role,"--exit-on-error","--single-transaction","--dbname",stage],stream,timeout=300)
        oid=self.oid(stage)
        if oid is None or self.schema_digest(stage)!=self.schema_digest(self.database):raise ValueError("Incompatible staged schema")
        self.sql("ALTER DATABASE "+ident(stage)+" ALLOW_CONNECTIONS false")
        if self.sessions(stage):raise ValueError("Staging database has unexpected sessions")
        return oid
    def cutover(self,stage,target_oid,retained,original_oid):
        for name,prefix in ((stage,"rwx_stage_"),(retained,"rwx_old_")):
            if not GENERATED.fullmatch(name) or not name.startswith(prefix):raise ValueError("Invalid restore names")
        if self.oid(self.database)!=original_oid or self.oid(stage)!=target_oid or self.oid(retained) is not None:raise ValueError("Database mapping changed")
        if self.sessions(self.database) or self.sessions(stage):raise ValueError("Unexpected connections")
        old,candidate,keep=map(ident,(self.database,stage,retained))
        self.sql(f"BEGIN; ALTER DATABASE {old} ALLOW_CONNECTIONS false;ALTER DATABASE {candidate} ALLOW_CONNECTIONS false;ALTER DATABASE {old} RENAME TO {keep};ALTER DATABASE {candidate} RENAME TO {old};ALTER DATABASE {old} ALLOW_CONNECTIONS true; COMMIT")
        if self.oid(self.database)!=target_oid or self.oid(retained)!=original_oid:raise ValueError("Cutover did not verify")
    def rollback(self,retained,failed,original_oid,staged_oid):
        for name,prefix in ((retained,"rwx_old_"),(failed,"rwx_failed_")):
            if not GENERATED.fullmatch(name) or not name.startswith(prefix):raise ValueError("Invalid restore names")
        current=self.oid(self.database)
        if current==original_oid and self.oid(retained) is None:return
        if current!=staged_oid or self.oid(retained)!=original_oid or self.oid(failed) is not None:raise ValueError("Ambiguous recovery mapping")
        if self.sessions(self.database) or self.sessions(retained):raise ValueError("Unexpected connections")
        current,keep,rejected=map(ident,(self.database,retained,failed))
        self.sql(f"BEGIN; ALTER DATABASE {current} ALLOW_CONNECTIONS false;ALTER DATABASE {current} RENAME TO {rejected};ALTER DATABASE {keep} RENAME TO {current};ALTER DATABASE {current} ALLOW_CONNECTIONS true; COMMIT")
        if self.oid(self.database)!=original_oid or self.oid(failed)!=staged_oid:raise ValueError("Rollback did not verify")
