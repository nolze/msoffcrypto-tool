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


def edit_agile_descriptor(edit):
    from xml.dom.minidom import parseString

    from msoffcrypto.method.container.ecma376_encrypted import ECMA376Encrypted

    with (INPUTS / ENCRYPTED[0]).open("rb") as stream:
        ole = OfficeFile(stream).file
        info = ole.openstream("EncryptionInfo").read()
        package = ole.openstream("EncryptedPackage").read()
    xml = parseString(info[8:])
    edit(xml)
    result = io.BytesIO()
    ECMA376Encrypted(package, info[:8] + xml.toxml(encoding="utf-8")).write_to(result)
    return OfficeFile(result)


@pytest.mark.parametrize("integrity", [True, False])
def test_agile_namespaces_and_optional_integrity(integrity):
    def edit(xml):
        root = xml.documentElement
        root.setAttribute("xmlns:e", root.namespaceURI)
        for name in ("keyData", "dataIntegrity"):
            node = xml.getElementsByTagName(name)[0]
            xml.renameNode(node, root.namespaceURI, "e:" + name)
        if not integrity:
            root.removeChild(node)

    document = edit_agile_descriptor(edit)
    document.load_key(password=PASSWORD)
    output = io.BytesIO()
    if not integrity:
        with pytest.raises(exceptions.DecryptionError, match="integrity"):
            document.decrypt(output, verify_integrity=True)
        assert not output.getvalue()
    document.decrypt(output, verify_integrity=integrity)
    assert output.getvalue() == (INPUTS.parent / "outputs/example.docx").read_bytes()
