import io
import os
import time
import unittest
import zipfile
from datetime import datetime, timedelta, timezone
from unittest import mock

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

    @unittest.skipUnless(hasattr(time, "tzset"), "needs time.tzset()")
    def test_timestamps_are_utc(self):
        self.addCleanup(time.tzset)
        with mock.patch.dict(os.environ, {"TZ": "UTC-9"}):  # UTC+09:00 in POSIX notation
            time.tzset()
            output = io.BytesIO()
            ECMA376Encrypted(b"package", b"info").write_to(output)

        now = datetime.now(timezone.utc).replace(tzinfo=None)
        with olefile.OleFileIO(output) as ole:
            self.assertLess(abs(ole.root.getctime() - now), timedelta(minutes=5))
            self.assertLess(abs(ole.root.getmtime() - now), timedelta(minutes=5))
