from pathlib import Path

import pytest

from msoffcrypto import OfficeFile, exceptions


@pytest.mark.parametrize("name", ["plain.xls", "plain_xlwt_padding.xls", "plain.ppt", "plain.doc"])
def test_load_key_on_plain_document(name):
    with (Path(__file__).parent / "inputs" / name).open("rb") as stream:
        document = OfficeFile(stream)
        assert not document.is_encrypted()
        with pytest.raises(exceptions.DecryptionError, match="not encrypted"):
            document.load_key(password="unused")


def test_missing_ppt_encryption_session(monkeypatch):
    with (Path(__file__).parent / "inputs/rc4cryptoapi_password.ppt").open("rb") as stream:
        document = OfficeFile(stream)
        monkeypatch.setattr("msoffcrypto.format.ppt97.construct_persistobjectdirectory", lambda data: {})
        with pytest.raises(exceptions.ParseError, match="session"):
            document.load_key(password="unused")
