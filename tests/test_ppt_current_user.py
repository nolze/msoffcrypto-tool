"""Check the decryption of PPT files whose Current User stream has trailing data."""

import io
import unittest
from os.path import dirname, join
from struct import pack, unpack_from

import olefile

from msoffcrypto import OfficeFile

#: directory with input
DATA_DIR = join(dirname(__file__), "inputs")


class PptCurrentUserTest(unittest.TestCase):
    """See module doc."""

    def test_keeps_data_after_the_current_user_atom(self):
        with open(join(DATA_DIR, "rc4cryptoapi_password.ppt"), "rb") as file_handle:
            data = bytearray(file_handle.read())
        with olefile.OleFileIO(bytes(data)) as ole:
            stream = ole.openstream("Current User").read()

        # Let the stream cover the rest of its last mini sector.
        size = 2 * 64
        self.assertLess(len(stream), size)
        position = data.index(stream)
        padding = b"\x01" * (size - len(stream))
        data[position + len(stream) : position + size] = padding
        name = data.index("Current User".encode("utf-16-le"))
        self.assertEqual(unpack_from("<I", data, name + 120)[0], len(stream))
        data[name + 120 : name + 124] = pack("<I", size)

        ppt = OfficeFile(io.BytesIO(data))
        ppt.load_key(password="Password1234_")
        outfile = io.BytesIO()
        ppt.decrypt(outfile)

        with olefile.OleFileIO(outfile) as ole:
            result = ole.openstream("Current User").read()
        self.assertEqual(result[:12], stream[:12])
        self.assertEqual(result[12:16], pack("<I", 0xE391C05F))  # headerToken
        self.assertEqual(result[16:], stream[16:] + padding)


if __name__ == "__main__":
    unittest.main()
