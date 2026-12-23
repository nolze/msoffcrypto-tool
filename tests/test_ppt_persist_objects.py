"""Check the decryption of the persist objects of PPT files."""

import io
import unittest
from os.path import dirname, join
from struct import pack, unpack_from

import olefile

from msoffcrypto import OfficeFile, exceptions
from msoffcrypto.format.ppt97 import construct_persistobjectdirectory
from msoffcrypto.method.rc4_cryptoapi import DocumentRC4CryptoAPI

#: directory with input
DATA_DIR = join(dirname(__file__), "inputs")
STREAM = "PowerPoint Document"
PASSWORD = "Password1234_"


class PptPersistObjectsTest(unittest.TestCase):
    """See module doc."""

    def setUp(self):
        with open(join(DATA_DIR, "rc4cryptoapi_password.ppt"), "rb") as file_handle:
            self.data = file_handle.read()
        encrypted = self.load(self.data)
        self.salt, self.key_size = encrypted.salt, encrypted.keySize
        self.directory = construct_persistobjectdirectory(encrypted.data)
        self.directory_offset = encrypted._current_edit().offsetPersistDirectory
        self.encrypted = self.stream(self.data)
        self.decrypted = self.stream(self.decrypt(self.data))

    def load(self, data):
        ppt = OfficeFile(io.BytesIO(data))
        ppt.load_key(password=PASSWORD)
        return ppt

    def decrypt(self, data):
        outfile = io.BytesIO()
        self.load(data).decrypt(outfile)
        return outfile.getvalue()

    def stream(self, data):
        with olefile.OleFileIO(data) as ole:
            return ole.openstream(STREAM).read()

    def with_stream(self, stream):
        outfile = io.BytesIO(self.data)
        with olefile.OleFileIO(outfile, write_mode=True) as ole:
            ole.write_stream(STREAM, bytes(stream))
            return outfile.getvalue()

    def rc4(self, data, persist_id):
        """Encrypt or decrypt a persist object."""
        return DocumentRC4CryptoAPI.decrypt(
            PASSWORD, self.salt, self.key_size, io.BytesIO(data), blocksize=len(data), block=persist_id
        ).read()

    def object(self, persist_id):
        offset = self.directory[persist_id]
        (rec_len,) = unpack_from("<I", self.decrypted, offset + 4)
        return offset, self.decrypted[offset : offset + 8 + rec_len]

    def test_objects_need_not_be_stored_in_identifier_order(self):
        first, last = min(self.directory), max(self.directory) - 1
        stream = bytearray(self.encrypted)
        for persist_id, other in ((first, last), (last, first)):
            offset, record = self.object(other)
            stream[offset : offset + len(record)] = self.rc4(record, persist_id)
            # The atom starts with its header and the header of its only entry.
            entry = self.directory_offset + 12 + 4 * (persist_id - first)
            stream[entry : entry + 4] = pack("<I", offset)

        result = self.stream(self.decrypt(self.with_stream(stream)))
        end = self.directory[max(self.directory)]  # CryptSession10Container
        self.assertEqual(result[:end], self.decrypted[:end])

    def test_encrypted_header_that_looks_like_an_unencrypted_record(self):
        persist_id = min(self.directory)
        offset, record = self.object(persist_id)
        for rec_type in (0x2F14, 0x0FF5, 0x1772):
            with self.subTest(rec_type=rec_type):
                key_stream = self.rc4(bytes(8), persist_id)
                patched = record[:2] + pack("<H", rec_type ^ unpack_from("<H", key_stream, 2)[0]) + record[4:]
                stream = bytearray(self.encrypted)
                stream[offset : offset + len(record)] = self.rc4(patched, persist_id)
                self.assertEqual(unpack_from("<H", stream, offset + 2)[0], rec_type)

                result = self.stream(self.decrypt(self.with_stream(stream)))
                self.assertEqual(result[offset : offset + len(record)], patched)

    def test_record_length_past_the_end_of_the_stream(self):
        persist_id = min(self.directory)
        offset, record = self.object(persist_id)
        stream = bytearray(self.encrypted)
        stream[offset : offset + 8] = self.rc4(record[:4] + pack("<I", len(stream)), persist_id)
        with self.assertRaises(exceptions.ParseError):
            self.decrypt(self.with_stream(stream))

    def test_object_offset_at_the_end_of_the_stream(self):
        entry = self.directory_offset + 12
        for remaining in (7, 0, -1):
            with self.subTest(remaining=remaining):
                stream = bytearray(self.encrypted)
                stream[entry : entry + 4] = pack("<I", len(stream) - remaining)
                with self.assertRaises(exceptions.ParseError):
                    self.decrypt(self.with_stream(stream))


if __name__ == "__main__":
    unittest.main()
