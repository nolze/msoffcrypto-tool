from pathlib import Path

import pytest

from msoffcrypto import OfficeFile, exceptions


def test_load_key_on_unencrypted_xls():
    path = Path(__file__).parent / "inputs" / "plain.xls"
    with path.open("rb") as stream:
        workbook = OfficeFile(stream)
        with pytest.raises((exceptions.ParseError, exceptions.DecryptionError)) as caught:
            workbook.load_key(password="unused")

    assert isinstance(caught.value, exceptions.DecryptionError)
    assert str(caught.value) == "Unencrypted document"
