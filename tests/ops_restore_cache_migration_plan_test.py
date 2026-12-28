import copy
import unittest
from ops_restore_cache_migration_plan import proposed_base,verify_normalized_diff,KEY,NAME
from ops_restore_transaction import RestoreTransactionError

BASE=b"""services:
  remnawave:
    image: fixture-app
  remnawave-redis:
    image: fixture-cache
    volumes:
      - valkey-socket:/var/run/valkey
    command: valkey-server
  remnawave-nginx:
    image: fixture-nginx
volumes:
  valkey-socket:
    name: valkey-socket
networks:
  remnawave-network:
    name: remnawave-network
"""
def configs():
    old={"name":"fixture","services":{"remnawave":{"image":"app"},"remnawave-redis":{"image":"cache","restart":"always",
         "volumes":[{"type":"volume","source":"valkey-socket","target":"/var/run/valkey","volume":{}}]}},
         "volumes":{"valkey-socket":{"name":"valkey-socket"}}}
    new=copy.deepcopy(old)
    new["services"]["remnawave-redis"]["volumes"].append({"type":"volume","source":KEY,"target":"/data","volume":{}})
    new["volumes"][KEY]={"name":NAME,"driver":"local"}
    return old,new

class MigrationPlanTests(unittest.TestCase):
    def test_exact_stock_mount_and_volume_catalog_edit(self):
        new=proposed_base(BASE)
        # Reversing the two exact inserted fragments reproduces every byte of
        # original stock config; unrelated comments and fields are untouched.
        self.assertEqual(new.replace(b"      - rwx-cache-data:/data\n",b"").replace(b"  rwx-cache-data:\n    name: remnawave-cache-data-rwx\n    driver: local\n",b""),BASE)
    def test_existing_data_mount_refused(self):
        with self.assertRaisesRegex(RestoreTransactionError,"already_present"):
            proposed_base(BASE.replace(b"valkey-socket:/var/run/valkey",b"valkey-socket:/var/run/valkey\n      - old:/data"))
    def test_missing_socket_refused(self):
        with self.assertRaisesRegex(RestoreTransactionError,"socket_mount_not_found"):
            proposed_base(BASE.replace(b"/var/run/valkey",b"/tmp"))
    def test_exact_normalized_diff_accepted(self):
        old,new=configs();self.assertTrue(verify_normalized_diff(old,new))
    def test_unrelated_change_refused(self):
        for kind in ("image","restart","socket","extra-mount","other-service"):
            old,new=configs()
            if kind=="image":new["services"]["remnawave-redis"]["image"]="other"
            elif kind=="restart":new["services"]["remnawave-redis"]["restart"]="no"
            elif kind=="socket":new["services"]["remnawave-redis"]["volumes"][0]["source"]="other"
            elif kind=="extra-mount":new["services"]["remnawave-redis"]["volumes"].append({"type":"bind","source":"/","target":"/host"})
            else:new["services"]["remnawave"]["image"]="other"
            with self.assertRaisesRegex(RestoreTransactionError,"diff_not_exact"):verify_normalized_diff(old,new)

if __name__=="__main__":unittest.main()
