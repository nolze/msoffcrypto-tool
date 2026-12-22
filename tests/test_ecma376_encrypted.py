import io
import struct
import unittest
import zipfile

import olefile

from msoffcrypto import OfficeFile
from msoffcrypto.method.container.ecma376_encrypted import ECMA376Encrypted


class EncryptedContainerTest(unittest.TestCase):
    def test_package_at_mini_stream_cutoff(self):
        info = b"descriptor" * 120
        for size in (4095, 4096, 4097):
            with self.subTest(size=size):
                package = b"P" * size
                output = io.BytesIO()
                ECMA376Encrypted(package, info).write_to(output)
                with olefile.OleFileIO(output) as ole:
                    self.assertEqual(ole.openstream("EncryptedPackage").read(), package)
                    self.assertEqual(ole.openstream("EncryptionInfo").read(), info)

    def test_difat_lists_every_fat_sector(self):
        # 110 FAT sectors (one DIFAT sector), 236 (it is exactly full), 237 (a second one is needed)
        for size, fat_count, difat_count in ((7_100_000, 110, 1), (15_300_000, 236, 1), (15_400_000, 237, 2)):
            with self.subTest(size=size):
                package = b"P" * size
                output = io.BytesIO()
                ECMA376Encrypted(package, b"descriptor").write_to(output)
                data = output.getvalue()
                self.assertEqual(struct.unpack_from("<I", data, 44), (fat_count,))
                sector, count = struct.unpack_from("<2I", data, 68)
                self.assertEqual(count, difat_count)
                entries = list(struct.unpack_from("<109I", data, 76))
                for _ in range(count):
                    *more, sector = struct.unpack_from("<128I", data, (sector + 1) * 512)
                    entries += more
                self.assertEqual(sector, 0xFFFFFFFE)  # ENDOFCHAIN
                self.assertEqual(entries[:fat_count], list(range(difat_count, difat_count + fat_count)))
                self.assertEqual(set(entries[fat_count:]) - {0xFFFFFFFF}, set())  # FREESECT
                with olefile.OleFileIO(output) as ole:
                    self.assertEqual(ole.openstream("EncryptedPackage").read(), package)

    def test_small_ooxml_round_trip(self):
        source = io.BytesIO()
        with zipfile.ZipFile(source, "w") as archive:
            archive.writestr(
                "[Content_Types].xml",
                '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>',
            )
        source.seek(0)
        encrypted = io.BytesIO()
        OfficeFile(source).encrypt("password", encrypted)
        encrypted.seek(0)
        document = OfficeFile(encrypted)
        document.load_key(password="password", verify_password=True)
        result = io.BytesIO()
        document.decrypt(result, verify_integrity=True)
        self.assertEqual(result.getvalue(), source.getvalue())

    def test_large_encryption_info(self):
        for size in (4095, 4096, 4097, 6400):
            for package_size in (4095, 12000):
                with self.subTest(size=size, package_size=package_size):
                    info = b"I" * size
                    package = b"P" * package_size
                    output = io.BytesIO()
                    ECMA376Encrypted(package, info).write_to(output)
                    with olefile.OleFileIO(output) as ole:
                        self.assertEqual(ole.openstream("EncryptedPackage").read(), package)
                        self.assertEqual(ole.openstream("EncryptionInfo").read(), info)
