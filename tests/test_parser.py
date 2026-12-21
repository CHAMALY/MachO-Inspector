import struct
import unittest
from macho_inspector import parse

class ParserTests(unittest.TestCase):
    def test_arm64(self):
        data = struct.pack('<8I',0xfeedfacf,0x100000c,0,2,0,0,0,0)
        self.assertEqual(parse(data)['architecture'],'ARM64')
    def test_arm64e(self):
        data = struct.pack('<8I',0xfeedfacf,0x100000c,2,2,0,0,0,0)
        self.assertEqual(parse(data)['architecture'],'ARM64e')
    def test_invalid(self):
        with self.assertRaises(ValueError): parse(b'bad')
    def test_truncated(self):
        with self.assertRaises(ValueError): parse(struct.pack('<8I',0xfeedfacf,0x100000c,0,2,1,24,0,0))
    def test_uuid(self):
        data = struct.pack('<8I',0xfeedfacf,0x100000c,0,2,1,24,0,0)+struct.pack('<2I',27,24)+bytes(16)
        self.assertEqual(parse(data)['uuid'],'00000000-0000-0000-0000-000000000000')
