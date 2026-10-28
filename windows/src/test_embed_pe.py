"""Structural and mutation checks with locally compiled disposable PE fixtures."""
import hashlib
import os
from pathlib import Path
import struct
import unittest
import pefile
from embed_pe import compose, recover, relocations, FOOTER


class EmbeddedLayout(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root=Path(os.environ['AV_EMBED_FIXTURE'])
        cls.host=(root/'embedded-host.exe').read_bytes()
        cls.payload=(root/'native-payload.dll').read_bytes()
        cls.hsha=hashlib.sha256(cls.host).hexdigest()
        cls.psha=hashlib.sha256(cls.payload).hexdigest()
        cls.result,cls.receipt=compose(cls.host,cls.payload,cls.hsha,cls.psha,'av_embedded_probe')
        cls.parsed=pefile.PE(data=cls.result)

    def test_recovery_and_tls_preserved(self):
        self.assertEqual(recover(self.result),self.host)
        h=pefile.PE(data=self.host)
        self.assertEqual(self.parsed.DIRECTORY_ENTRY_TLS.struct.__pack__(),h.DIRECTORY_ENTRY_TLS.struct.__pack__())
        self.assertEqual(self.parsed.OPTIONAL_HEADER.DllCharacteristics,h.OPTIONAL_HEADER.DllCharacteristics)
        self.assertEqual(self.parsed.OPTIONAL_HEADER.DATA_DIRECTORY[12].__pack__(),h.OPTIONAL_HEADER.DATA_DIRECTORY[12].__pack__())
        self.assertFalse(any(s.Characteristics & 0xa0000000 == 0xa0000000 for s in self.parsed.sections))

    def test_relocations_and_imports(self):
        h,p=pefile.PE(data=self.host),pefile.PE(data=self.payload)
        shift=self.receipt['payloadRvaShift']
        result=set(relocations(self.parsed))
        self.assertTrue(set(relocations(h))<=result)
        self.assertTrue({r+shift for r in relocations(p)}<=result)
        delta=h.OPTIONAL_HEADER.ImageBase+shift-p.OPTIONAL_HEADER.ImageBase
        for rva in relocations(p):
            self.assertEqual(self.parsed.get_dword_at_rva(rva+shift),(p.get_dword_at_rva(rva)+delta)&0xffffffff)
        self.assertEqual(sum(len(d.imports) for d in self.parsed.DIRECTORY_ENTRY_IMPORT),
                         sum(len(d.imports) for x in (h,p) for d in x.DIRECTORY_ENTRY_IMPORT))
        before=[(d.dll,[(i.name,i.ordinal) for i in d.imports]) for x in (h,p) for d in x.DIRECTORY_ENTRY_IMPORT]
        after=[(d.dll,[(i.name,i.ordinal) for i in d.imports]) for d in self.parsed.DIRECTORY_ENTRY_IMPORT]
        self.assertEqual(before,after)

    def test_modified_input_refused(self):
        for index in [0,len(self.host)//2,len(self.host)-1]:
            bad=bytearray(self.host);bad[index]^=1
            with self.assertRaises(ValueError):compose(bad,self.payload,self.hsha,self.psha,'av_embedded_probe')
        bad=bytearray(self.payload);bad[-1]^=1
        with self.assertRaises(ValueError):compose(self.host,bad,self.hsha,self.psha,'av_embedded_probe')

    def test_second_tls_template_refused(self):
        p=pefile.PE(data=self.payload);bad=bytearray(self.payload)
        struct.pack_into('<II',bad,p.OPTIONAL_HEADER.DATA_DIRECTORY[9].get_file_offset(),4096,24)
        with self.assertRaises(ValueError):compose(self.host,bad,self.hsha,hashlib.sha256(bad).hexdigest(),'av_embedded_probe')

    def test_missing_export_and_malformed_footer(self):
        with self.assertRaises(ValueError):compose(self.host,self.payload,self.hsha,self.psha,'missing_install')
        for index in [len(self.result)-FOOTER.size,len(self.result)-FOOTER.size+16,len(self.result)-FOOTER.size+44]:
            bad=bytearray(self.result);bad[index]^=0x80
            with self.assertRaises(ValueError):recover(bad)
        with self.assertRaises(ValueError):recover(self.result[:-1])


if __name__=='__main__':unittest.main()
