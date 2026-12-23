"""Check the persist object directory of decrypted PPT files."""

import io
import unittest
from os.path import dirname, join

from msoffcrypto import OfficeFile
from msoffcrypto.format.ppt97 import (
    PersistDirectoryAtom,
    PersistDirectoryEntry,
    RecordHeader,
    _parsePersistDirectoryAtom,
    _removePersistObject,
    construct_persistobjectdirectory,
)

#: directory with input
DATA_DIR = join(dirname(__file__), "inputs")


class PptPersistDirectoryTest(unittest.TestCase):
    """See module doc."""

    def test_decrypted_directory_omits_only_the_crypt_session(self):
        with open(join(DATA_DIR, "rc4cryptoapi_password.ppt"), "rb") as file_handle:
            encrypted = OfficeFile(file_handle)
            expected = construct_persistobjectdirectory(encrypted.data)
            del expected[encrypted._current_edit().encryptSessionPersistIdRef]

            encrypted.load_key(password="Password1234_")
            outfile = io.BytesIO()
            encrypted.decrypt(outfile)

        decrypted = OfficeFile(outfile)
        self.assertEqual(construct_persistobjectdirectory(decrypted.data), expected)

        # The offset of the removed object must not be left behind as another entry.
        stream = decrypted.data.powerpointdocument
        stream.seek(decrypted._current_edit().offsetPersistDirectory)
        atom = _parsePersistDirectoryAtom(stream)
        self.assertEqual([(e.persistId, e.cPersist) for e in atom.rgPersistDirEntry], [(1, 3)])
        self.assertEqual(atom.rh.recLen, 16)

    def remove(self, entries, persist_id):
        entries = [PersistDirectoryEntry(first, len(offsets), offsets) for first, offsets in entries]
        rec_len = sum(4 + 4 * entry.cPersist for entry in entries)
        atom = PersistDirectoryAtom(RecordHeader(0, 0, 0x1772, rec_len), entries)
        atom = _removePersistObject(atom, persist_id)
        self.assertEqual(atom.rh.recLen, sum(4 + 4 * entry.cPersist for entry in atom.rgPersistDirEntry))
        for entry in atom.rgPersistDirEntry:
            self.assertEqual(entry.cPersist, len(entry.rgPersistOffset))
        return [(entry.persistId, entry.rgPersistOffset) for entry in atom.rgPersistDirEntry]

    def test_removes_object_from_any_entry(self):
        entries = [(1, [10, 20]), (5, [50, 60, 70])]
        self.assertEqual(self.remove(entries, 7), [(1, [10, 20]), (5, [50, 60])])
        self.assertEqual(self.remove(entries, 6), [(1, [10, 20]), (5, [50]), (7, [70])])
        self.assertEqual(self.remove(entries, 5), [(1, [10, 20]), (6, [60, 70])])

    def test_drops_an_entry_that_becomes_empty(self):
        self.assertEqual(self.remove([(1, [10, 20]), (5, [50])], 5), [(1, [10, 20])])


if __name__ == "__main__":
    unittest.main()
