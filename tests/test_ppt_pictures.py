"""Check the decryption of the Pictures stream of PPT files."""

import io
import unittest
from hashlib import md5
from os.path import dirname, join
from struct import pack, unpack_from

import olefile

from msoffcrypto import OfficeFile
from msoffcrypto.format.ppt97 import _decryptPictures

#: directory with input
DATA_DIR = join(dirname(__file__), "inputs")


class PptPicturesTest(unittest.TestCase):
    """See module doc."""

    def test_decrypts_pictures(self):
        # Created with Apache POI. Contains a PNG, a JPEG, an EMF and a WMF picture.
        with open(join(DATA_DIR, "rc4cryptoapi_pictures.ppt"), "rb") as file_handle:
            ppt = OfficeFile(file_handle)
            ppt.load_key(password="Password1234_")
            outfile = io.BytesIO()
            ppt.decrypt(outfile)

        with olefile.OleFileIO(outfile) as ole:
            pictures = ole.openstream("Pictures").read()

        records = []
        pos = 0
        while pos < len(pictures):
            _, rec_type, rec_len = unpack_from("<HHI", pictures, pos)
            records.append((rec_type, pictures[pos + 8 : pos + 8 + rec_len]))
            pos += 8 + rec_len

        self.assertEqual(pos, len(pictures))
        self.assertEqual([rec_type for rec_type, _ in records], [0xF01E, 0xF01D, 0xF01A, 0xF01B])
        # rgbUid1 is the MD5 digest of the picture, which starts after a tag of 1 byte.
        for (_, body), magic in zip(records, (b"\x89PNG\r\n", b"\xff\xd8\xff")):
            self.assertTrue(body[17:].startswith(magic))
            self.assertEqual(md5(body[17:]).digest(), body[:16])
        # zlib streams, after a metafileHeader of 34 bytes
        for _, body in records[2:]:
            self.assertEqual(body[16 + 34], 0x78)

    def test_field_boundaries(self):
        def record(instance, rec_type, *fields):
            return [pack("<HHI", instance << 4, rec_type, sum(map(len, fields))), *fields]

        name = b"n\0a\0"
        embedded = record(0x6E1, 0xF01E, b"u" * 16, b"v" * 16, b"\xff", b"PNG data")
        fbse_fields = [b"\6", b"\6", b"u" * 16, b"\1\0", b"size", b"cref", b"dely", b"\0", b"\4", b"\0", b"\0", name]
        fields = record(6, 0xF007, *fbse_fields, *embedded)
        fields += record(0x3D5, 0xF01A, b"u" * 16, b"v" * 16, b"h" * 34, b"EMF data")
        fields += record(0x46A, 0xF01D, b"u" * 16, b"\xff", b"JPEG data")

        seen = []
        result = _decryptPictures(b"".join(fields), lambda buf: seen.append(buf) or buf)
        self.assertEqual(result, b"".join(fields))
        self.assertEqual(seen, fields)

    def test_leaves_unknown_data_unchanged(self):
        data = pack("<HHI", 0x46A0, 0xF01D, 20) + b"u" * 16 + b"\xffJPG" + b"\x01" * 20
        xor = lambda buf: bytes(255 - b for b in buf)
        encrypted = xor(data[:28]) + data[28:]
        self.assertEqual(_decryptPictures(encrypted, xor), data)
        self.assertEqual(_decryptPictures(b"", xor), b"")


if __name__ == "__main__":
    unittest.main()
