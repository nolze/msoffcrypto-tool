import io
from pathlib import Path
from unittest.mock import Mock

import pytest

from msoffcrypto import OfficeFile, exceptions

INPUTS = Path(__file__).parent / "inputs"
PASSWORD = "Password1234_"
ENCRYPTED = ["example_password.docx", "ecma376standard_password.docx"]


@pytest.mark.parametrize("name", ENCRYPTED)
def test_wrong_password_does_not_write(name):
    with (INPUTS / name).open("rb") as stream:
        document = OfficeFile(stream)
        document.load_key(password="wrong")
        output = Mock()
        with pytest.raises(exceptions.InvalidKeyError):
            document.decrypt(output)
        output.write.assert_not_called()


def test_failed_integrity_check_does_not_write():
    with (INPUTS / ENCRYPTED[0]).open("rb") as stream:
        document = OfficeFile(stream)
        document.load_key(password=PASSWORD)
        document.info["encryptedHmacValue"] = bytes(64)
        output = Mock()
        with pytest.raises(exceptions.InvalidKeyError):
            document.decrypt(output, verify_integrity=True)
        output.write.assert_not_called()
