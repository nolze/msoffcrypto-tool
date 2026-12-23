"""Check that DOC files with XOR obfuscation, which is not supported, are rejected."""

import io
import unittest
from os.path import dirname, join

from msoffcrypto import OfficeFile, exceptions

#: directory with input
DATA_DIR = join(dirname(__file__), "inputs")


class DocXorTest(unittest.TestCase):
    """See module doc."""

    def test_load_key_rejects_xor_obfuscation(self):
        with open(join(DATA_DIR, "rc4cryptoapi_password.doc"), "rb") as file_handle:
            data = bytearray(file_handle.read())
        fib = data.index(b"\xec\xa5")  # FibBase.wIdent
        data[fib + 11] |= 0x80  # FibBase.fObfuscation

        doc = OfficeFile(io.BytesIO(data))
        self.assertTrue(doc.is_encrypted())
        with self.assertRaisesRegex(exceptions.DecryptionError, "XOR"):
            doc.load_key(password="Password1234_")


if __name__ == "__main__":
    unittest.main()
