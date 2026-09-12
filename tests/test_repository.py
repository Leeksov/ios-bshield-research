"""Cross-check published evidence and input/error handling, without IDA."""
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import struct
import unittest

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('recovery',ROOT/'tools/bshield_recover.py')
r=importlib.util.module_from_spec(spec);spec.loader.exec_module(r)


def image():
    data=bytearray(0x110)
    struct.pack_into('<8I',data,0,0xFEEDFACF,0x100000C,0,6,1,72,0,0)
    struct.pack_into('<II16sQQQQIIII',data,32,0x19,72,b'__DATA',0x4000,0x1000,0x100,16,3,3,0,0)
    data[0x100:]=bytes(range(16))
    return data


class InputTests(unittest.TestCase):
    def test_segment_translation(self):
        self.assertEqual(r.read_va(image(),0x4005,4),bytes([5,6,7,8]))
        for address,size in [(0x400f,2),(0x3fff,1),(0x4000,-1),(-1,1)]:
            with self.assertRaises(ValueError):r.read_va(image(),address,size)

    def test_malformed_commands(self):
        cases=[b'',image()[:40]]
        for offset,value in [(16,2),(20,8),(36,8),(36,73),(96,1)]:
            altered=image();struct.pack_into('<I',altered,offset,value);cases.append(altered)
        for raw in cases:
            with self.subTest(size=len(raw)),self.assertRaises(ValueError):list(r.segments(raw))

    def test_invalid_execution_arguments_before_loading(self):
        for kwargs in [{'backend':'typo'},{'budget':0},{'budget':-1},{'backend':'chomper'}]:
            with self.assertRaises(ValueError):r.extract('unused-nonexistent-file',**kwargs)

    def test_invalid_crypto_parameters(self):
        for state,counter,rounds in [(bytes(63),0,10),(bytes(64),-1,10),
                                    (bytes(64),1<<32,10),(bytes(64),0,0),
                                    (bytes(64),0,11),(bytes(64),0,2.5)]:
            with self.assertRaises(ValueError):r.chacha_block(state,counter,rounds)
        with self.assertRaises(ValueError):r.poly1305(b'',bytes(31))
        with self.assertRaises(ValueError):r.recover(bytes(15),bytes(64))


class EvidenceTests(unittest.TestCase):
    def test_container_matches_manifest_and_index(self):
        payload=(ROOT/'analysis/recovery/registry.bin').read_bytes()
        digest=hashlib.sha256(payload).hexdigest()
        for backend in ['unicorn','chomper']:
            manifest=json.loads((ROOT/('analysis/recovery/'+backend+'.json')).read_text())
            self.assertEqual(manifest['plaintext_sha256'],digest)
            self.assertEqual(manifest['sha256'],r.SHA256)
        # JSON serialization represents the tuple of offsets as a list.
        self.assertEqual(json.loads(json.dumps(r.registry(payload))),
                         json.loads((ROOT/'analysis/recovery/registry.json').read_text()))
        native=json.loads((ROOT/'analysis/recovery/field-native-validation.json').read_text())
        self.assertEqual(native['registry_sha256'],digest)
        self.assertEqual(native['fields_checked'],391)
        self.assertEqual([row['id'] for row in native['fields']],list(range(391)))
        for row,field in zip(native['fields'],r.registry(payload)['fields']):
            self.assertTrue(row['matched']);self.assertEqual(row['size'],field['size'])

    def test_field_table_matches_json(self):
        fields=json.loads((ROOT/'analysis/recovery/fields.json').read_text())['fields']
        expected=['| %d | %d | %d | `%s` |'%(f['id'],f['offset'],f['size'],f['text_utf8'].replace('|','\\|')) for f in fields]
        actual=[line for line in (ROOT/'docs/registry-fields.md').read_text().splitlines() if re.match(r'^\| \d+ \|',line)]
        self.assertEqual(actual,expected)

    def test_call_counts_and_table_consistency(self):
        calls=json.loads((ROOT/'analysis/audit/direct-calls.json').read_text())
        self.assertEqual(calls['sha256'],r.SHA256)
        for entry in calls['targets'].values():
            self.assertEqual(entry['count'],len(set(entry['sites'])))
            self.assertTrue(all(int(site,16)%4==0 for site in entry['sites']))
        self.assertEqual(calls['targets']['0x3a0924']['count'],394)
        table=json.loads((ROOT/'analysis/audit/monitor-table.json').read_text())
        self.assertEqual([row['mask'] for row in table['records']],[1,2,4,8])
        self.assertEqual([int(row['address'],16) for row in table['records']],list(range(0x451a20,0x451a80,24)))
        strings=json.loads((ROOT/'analysis/audit/xor-strings.json').read_text())
        self.assertEqual(strings['occurrences'],len(strings['strings']))
        self.assertEqual(strings['unique'],len({row['text'] for row in strings['strings']}))

    def test_local_documentation_links(self):
        for file in [ROOT/'README.md',*sorted((ROOT/'docs').glob('*.md')),ROOT/'analysis/function-map.md']:
            for target in re.findall(r'\]\(([^)]+)\)',file.read_text()):
                if target.startswith(('https:','http:','#')):continue
                self.assertTrue((file.parent/target.split('#')[0]).exists(),(file.name,target))


if __name__=='__main__':unittest.main()
