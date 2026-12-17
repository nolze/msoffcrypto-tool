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


def test_certificate_key_selection():
    import base64
    import datetime
    import hmac

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding, rsa

    with (INPUTS / ENCRYPTED[0]).open("rb") as stream:
        original = OfficeFile(stream)
        original.load_key(password=PASSWORD)
        key = original.secret_key

    def make_certificate():
        private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "Test")])
        cert = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(private.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(datetime.datetime(2025, 1, 1))
            .not_valid_after(datetime.datetime(2035, 1, 1))
            .sign(private, hashes.SHA256())
        )
        pem = private.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        der = cert.public_bytes(serialization.Encoding.DER)
        return pem, {
            "X509Certificate": der,
            "encryptedKeyValue": private.public_key().encrypt(key, padding.PKCS1v15()),
            "certVerifier": hmac.digest(key, der, "sha512"),
        }

    def with_certificates(*entries):
        def edit(xml):
            uri = "http://schemas.microsoft.com/office/2006/keyEncryptor/certificate"
            parent = xml.getElementsByTagName("keyEncryptors")[0]
            for attrs in entries:
                wrapper = xml.createElement("keyEncryptor")
                wrapper.setAttribute("uri", uri)
                node = xml.createElementNS(uri, "c:encryptedKey")
                for name, value in attrs.items():
                    node.setAttribute(name, base64.b64encode(value).decode())
                wrapper.appendChild(node)
                parent.appendChild(wrapper)

        return edit_agile_descriptor(edit)

    pem, entry = make_certificate()
    _, other = make_certificate()
    invalid = dict(entry, certVerifier=bytes(64))
    for document in (with_certificates(), with_certificates(other), with_certificates(invalid)):
        with pytest.raises(exceptions.InvalidKeyError):
            document.load_key(private_key=io.BytesIO(pem))
    document = with_certificates(other, invalid, entry)
    document.load_key(private_key=io.BytesIO(pem))
    output = io.BytesIO()
    document.decrypt(output, verify_integrity=True)
    assert output.getvalue() == (INPUTS.parent / "outputs/example.docx").read_bytes()


def test_empty_password_round_trip():
    source = (INPUTS.parent / "outputs/example.docx").read_bytes()
    encrypted = io.BytesIO()
    OfficeFile(io.BytesIO(source)).encrypt("", encrypted)
    document = OfficeFile(encrypted)
    with pytest.raises(exceptions.DecryptionError, match="No key specified"):
        document.load_key()
    document.load_key(password="", verify_password=True)
    result = io.BytesIO()
    document.decrypt(result, verify_integrity=True)
    assert result.getvalue() == source
