import importlib.util
import json
from pathlib import Path
import struct
import unittest

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('recovery',ROOT/'tools/bshield_recover.py')
r=importlib.util.module_from_spec(spec); spec.loader.exec_module(r)

class RecoveryTests(unittest.TestCase):
    def test_rfc8439_poly1305(self):
        key=bytes.fromhex('85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b')
        self.assertEqual(r.poly1305(b'Cryptographic Forum Research Group',key).hex(),
                         'a8061dc1305136c6c22b8baf0c0127a9')

    def test_rfc8439_chacha_block(self):
        state=b'expand 32-byte k'+bytes(range(32))+struct.pack('<I',1)+bytes.fromhex('000000090000004a00000000')
        self.assertEqual(r.chacha_block(state,1).hex(),
            '10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e'
            'd2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e')

    def test_backend_manifests_agree(self):
        a=json.loads((ROOT/'analysis/recovery/unicorn.json').read_text())
        b=json.loads((ROOT/'analysis/recovery/chomper.json').read_text())
        for field in ['state','poly_key','tag','plaintext_sha256','count','instructions']:
            self.assertEqual(a[field],b[field])
        self.assertTrue(a['tag_verified'] and b['tag_verified'])

    def test_registry_boundaries(self):
        p=(ROOT/'analysis/recovery/registry.bin').read_bytes()
        info=r.registry(p)
        self.assertEqual(info['count'],391)
        self.assertEqual(info['offsets'][0],1636)
        self.assertEqual(info['offsets'][-1],8453)
        for broken in [p[:100],p+b'\0',b'\xff'*4+p[4:]]:
            with self.assertRaises(ValueError): r.registry(broken)

    def test_native_rejection_length(self):
        trace=json.loads((ROOT/'analysis/recovery/chomper-native.json').read_text())
        snapshot=json.loads((ROOT/'analysis/recovery/unicorn.json').read_text())
        plaintext=(ROOT/'analysis/recovery/registry.bin').read_bytes()
        state=bytes.fromhex(snapshot['state'])
        ciphertext=bytearray()
        for off in range(0,len(plaintext),64):
            ciphertext.extend(a^b for a,b in zip(plaintext[off:off+64],r.chacha_block(state,off//64+1)))
        lengths=bytes.fromhex(trace['updates'][-1]['bytes'])
        self.assertEqual(struct.unpack('<QQ',lengths),(0,8192))
        actual=r.poly1305(bytes(ciphertext)+b'\0'*((-len(ciphertext))%16)+lengths,bytes.fromhex(snapshot['poly_key']))
        self.assertEqual(actual.hex(),trace['tag_comparisons'][0]['actual'])
        self.assertNotEqual(actual.hex(),snapshot['tag'])
        self.assertEqual(trace['retval'],0)

    def test_inner_field_values(self):
        decoded=r.decode_fields((ROOT/'analysis/recovery/registry.bin').read_bytes())
        self.assertEqual(decoded['count'],391)
        fields=decoded['fields']
        for i,text in [(0,'i'),(17,'bshield.Config.server_url'),
                       (109,'bshield.ShieldRequest'),(150,'controller'),(390,'_dyld_get_image_header')]:
            self.assertEqual(fields[i]['text_utf8'],text)
        self.assertTrue(all(x['text_utf8'] is not None for x in fields))
        self.assertEqual(decoded,json.loads((ROOT/'analysis/recovery/fields.json').read_text()))

    def test_archive_hashes(self):
        import hashlib
        manifest=json.loads((ROOT/'history/ad4426b/manifest.json').read_text())
        for row in manifest:
            self.assertEqual(hashlib.sha256((ROOT/row['archive']).read_bytes()).hexdigest(),row['sha256'])

    @unittest.skipUnless((ROOT/'context/bshield').exists(),'Private binary is not distributed')
    def test_all_inner_fields_against_native_slice(self):
        import sys
        sys.path.insert(0,str(ROOT/'tools'))
        try:
            from verify_field_slice import verify
            result=verify(ROOT/'context/bshield',(ROOT/'analysis/recovery/registry.bin').read_bytes())
        finally:
            sys.path.pop(0)
        self.assertEqual(result['fields_checked'],391)
        self.assertTrue(result['all_matched'])

    @unittest.skipUnless((ROOT/'context/bshield').exists(),'Private binary is not distributed')
    def test_native_prefix_and_tag(self):
        blob,snapshot=r.extract(ROOT/'context/bshield')
        state=bytes.fromhex(snapshot['state'])
        self.assertEqual(r.chacha_block(state,0)[:32].hex(),snapshot['poly_key'])
        self.assertEqual(r.recover(blob,state),(ROOT/'analysis/recovery/registry.bin').read_bytes())
        for pos in [0,64,len(blob)-1]:
            altered=bytearray(blob); altered[pos]^=1
            with self.assertRaisesRegex(ValueError,'Authentication failed'):
                r.recover(altered,state)
        with self.assertRaisesRegex(RuntimeError,'budget'):
            r.extract(ROOT/'context/bshield',budget=10)

if __name__=='__main__': unittest.main()
