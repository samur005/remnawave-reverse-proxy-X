import unittest
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).parents[1]/'src/modules'))
import ops_netbird_fixed_origin as f
import ops_netbird_setup as n

class FixedOriginTests(unittest.TestCase):
    def test_policy_fixed_ip_not_dns_result(self):
        s=f.fixed_origin('https://mesh.example.net','8.8.8.8')
        p=f.render_policy(s)
        self.assertEqual(p['hosts'].splitlines()[-1],'8.8.8.8 mesh.example.net')
        self.assertIn('IPAddressAllow=8.8.8.8/32\nIPAddressDeny=any\n',p['unit.conf'])
        self.assertIn('/hosts:/etc/hosts',p['unit.conf'])
        self.assertIn('/resolv.conf:/etc/resolv.conf',p['unit.conf'])
        self.assertIn('hosts: files dns\n',p['nsswitch.conf'])
        self.assertEqual(p['resolv.conf'].splitlines()[0],'nameserver 8.8.8.8')
        self.assertIn('Environment=NB_FORCE_RELAY=true',p['unit.conf'])
        self.assertIn('CapabilityBoundingSet=~CAP_SYS_ADMIN CAP_BPF CAP_SYS_MODULE CAP_SYS_PTRACE CAP_NET_RAW',p['unit.conf'])
        self.assertIn('--force-relay=true',f.join_flags(s))
        self.assertIn('--allow-remote-jobs=false',f.join_flags(s))
        self.assertIn('--disable-dns=true',f.join_flags(s))
        self.assertIn('--disable-client-routes=true',f.join_flags(s))
        self.assertIn('--disable-server-routes=true',f.join_flags(s))
        self.assertFalse(f.FIXED_ORIGIN_JOIN_RELEASE_VERIFIED)
        self.assertFalse(n.JOIN_RELEASE_VERIFIED)
        self.assertTrue(n.INSTALL_RELEASE_VERIFIED and n.ARM64_INSTALL_RELEASE_VERIFIED)
    def test_reject_not_fixed_public_selfhosted(self):
        for u,ip in (
            ('https://api.netbird.io','8.8.8.8'),('https://x.netbird.io','8.8.8.8'),
            ('https://netbird.io','8.8.8.8'),('https://foo.local','8.8.8.8'),
            ('https://mesh.example.net:443','8.8.8.8'),('https://mesh.example.net/path','8.8.8.8'),
            ('https://mesh.example.net\n','8.8.8.8'),('https://mesh.example.net@evil.net','8.8.8.8'),
            ('http://mesh.example.net','8.8.8.8'),('https://8.8.8.8','8.8.8.8'),
            ('https://mesh.example.net','192.0.2.1'),('https://mesh.example.net','10.0.0.2'),
            ('https://mesh.example.net','169.254.169.254'),('https://mesh.example.net','100.64.0.1'),
            ('https://mesh.example.net','127.0.0.1'),('https://mesh.example.net','224.0.0.1'),
            ('https://mesh.example.net','::ffff:8.8.8.8'),('https://mesh.example.net','8.8.8.8/24'),
            ('https://mesh.example.net','8.8.8.8\nIPAddressAllow=any'),
        ):
            with self.subTest(u=u,ip=ip),self.assertRaises(ValueError):f.fixed_origin(u,ip)
        with self.assertRaises(ValueError):
            f.render_policy(f.FixedOrigin('https://mesh.example.net','evil.net','8.8.8.8'))

if __name__=='__main__':unittest.main()
