"""Check that malformed Office files raise ParseError."""

import binascii
import io
import unittest
from os.path import dirname, join
from struct import pack
from xml.parsers.expat import ExpatError

from msoffcrypto import OfficeFile, exceptions
from msoffcrypto.format.ooxml import _parseinfo
from msoffcrypto.format.ppt97 import _parseCryptSession10Container, construct_persistobjectdirectory

#: directory with input
DATA_DIR = join(dirname(__file__), "inputs")


class MalformedFileTest(unittest.TestCase):
    """See module doc."""

    def patched(self, name, offset, old, new):
        with open(join(DATA_DIR, name), "rb") as file_handle:
            data = bytearray(file_handle.read())
        self.assertEqual(data[offset : offset + len(old)], old)
        data[offset : offset + len(new)] = new
        return io.BytesIO(bytes(data))

    def test_xls_workbook_without_bof(self):
        file_handle = self.patched("plain.xls", 512, b"\x09\x08", b"\x00\x00")  # Workbook's first record id
        with self.assertRaises(exceptions.ParseError):
            OfficeFile(file_handle).is_encrypted()

    def test_ppt_current_user_bad_rec_ver(self):
        file_handle = self.patched("plain.ppt", 42496, b"\x00", b"\x01")  # CurrentUserAtom recVer
        with self.assertRaises(exceptions.ParseError):
            OfficeFile(file_handle).is_encrypted()

    def test_ooxml_truncated_encryption_info(self):
        # version only / standard header cut short
        for data in (b"", b"\x04\x00", pack("<HH", 4, 2), pack("<HHII", 4, 2, 0x24, 32)):
            with self.subTest(data=data), self.assertRaises(exceptions.ParseError):
                _parseinfo(io.BytesIO(data))

    def test_ppt_crypt_session_record_bounds(self):
        header = pack("<HHI", 0xF, 0x2F14, 4)
        for record in (header[:-1], header + b"abc"):
            with self.subTest(record=record), self.assertRaises(exceptions.ParseError):
                _parseCryptSession10Container(io.BytesIO(record))

        stream = io.BytesIO(b"prefix" + header + b"abcd")
        stream.seek(6)
        self.assertEqual(_parseCryptSession10Container(stream).data, b"abcd")

    def test_ppt_decrypt_checks_crypt_session_length(self):
        with open(join(DATA_DIR, "rc4cryptoapi_password.ppt"), "rb") as file_handle:
            ppt = OfficeFile(file_handle)
            ppt.load_key(password="Password1234_")

            # Exercise decrypt's own check after successful password verification.
            stream = ppt.data.powerpointdocument
            directory = construct_persistobjectdirectory(ppt.data)
            size = stream.seek(0, io.SEEK_END)
            for offset in directory.values():
                stream.seek(offset + 2)
                if stream.read(2) == pack("<H", 0x2F14):
                    stream.write(pack("<I", size - offset - 8 + 1))
                    break
            else:
                self.fail("Missing CryptSession10Container in test fixture")

            with self.assertRaisesRegex(exceptions.ParseError, "CryptSession10Container"):
                ppt.decrypt(io.BytesIO())

    def test_truncated_agile_xml(self):
        with open(join(DATA_DIR, "example_password.xlsx"), "rb") as file_handle:
            data = file_handle.read()
        with self.assertRaises(exceptions.ParseError) as error:
            OfficeFile(io.BytesIO(data[:-256]))
        self.assertIsInstance(error.exception.__cause__, ExpatError)

    def test_invalid_agile_fields(self):
        with open(join(DATA_DIR, "example_password.xlsx"), "rb") as file_handle:
            data = file_handle.read()
        # Keep the stream length unchanged when editing XML inside the OLE file.
        for old, new, cause in (
            (b"<keyData ", b"<badData ", IndexError),
            (b'blockSize="16"', b'blockSize="xx"', ValueError),
            (b'=="/>', b'!!"/>', binascii.Error),
        ):
            with self.subTest(field=old):
                self.assertIn(old, data)
                with self.assertRaises(exceptions.ParseError) as error:
                    OfficeFile(io.BytesIO(data.replace(old, new, 1)))
                self.assertIsInstance(error.exception.__cause__, cause)


if __name__ == "__main__":
    unittest.main()
