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


def test_agile_data_key_length_is_independent_of_password_key_length(monkeypatch):
    from msoffcrypto.method.ecma376_agile import ECMA376Agile

    with (INPUTS / ENCRYPTED[0]).open("rb") as stream:
        data = stream.read().replace(b'keyBits="256"', b'keyBits="192"', 1)
    document = OfficeFile(io.BytesIO(data))
    assert document.info["passwordKeyBits"] == 256
    key = bytes(range(24))
    monkeypatch.setattr(ECMA376Agile, "makekey_from_password", lambda *args: key + bytes(8))
    document.load_key(password=PASSWORD)
    assert document.secret_key == key


@pytest.mark.parametrize("name", ENCRYPTED)
@pytest.mark.parametrize("package", [b"short", bytes(8) + b"x", (17).to_bytes(8, "little") + bytes(16),
                                     (2**32 + 1).to_bytes(8, "little") + bytes(16)])
def test_invalid_package_size(name, package):
    with (INPUTS / name).open("rb") as stream:
        document = OfficeFile(stream)
        document.load_key(secret_key=bytes(16))
        document.file.openstream = Mock(return_value=io.BytesIO(package))
        output = Mock()
        with pytest.raises(exceptions.ParseError, match="EncryptedPackage"):
            document.decrypt(output)
        output.write.assert_not_called()
