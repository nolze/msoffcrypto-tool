"""Check that malformed Office files raise ParseError."""

import binascii
import io
import unittest
from os.path import dirname, join
from xml.parsers.expat import ExpatError

from msoffcrypto import OfficeFile, exceptions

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
