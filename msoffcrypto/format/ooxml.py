from __future__ import annotations

import base64
import io
import logging
import zipfile
from collections.abc import Iterator
from struct import unpack
from typing import BinaryIO
from xml.dom.minidom import parseString
from xml.parsers.expat import ExpatError

import olefile

from msoffcrypto import exceptions
from msoffcrypto.format import base
from msoffcrypto.format.common import _parse_encryptionheader, _parse_encryptionverifier
from msoffcrypto.method.ecma376_agile import ECMA376Agile
from msoffcrypto.method.ecma376_standard import ECMA376Standard

logger = logging.getLogger(__name__)
logger.addHandler(logging.NullHandler())

_ZIP_EOCD_SIGNATURE = b"PK\x05\x06"
_ZIP_EOCD_SIZE = 22
_ZIP_MAX_COMMENT_SIZE = 0xFFFF
_ZIP_MAX_TAIL_SIZE = _ZIP_EOCD_SIZE + _ZIP_MAX_COMMENT_SIZE  # 22 + 65535 = 65557


def _is_zipfile_tail(tail: bytes) -> bool:
    """Return True if ``tail`` is the trailing bytes of a valid zip file.

    ``zipfile.is_zipfile`` needs a seekable file and validates the
    end-of-central-directory record found in the last ``_ZIP_MAX_TAIL_SIZE``
    bytes.  This equivalent check only needs those trailing bytes, so a
    decrypted stream can be validated without buffering the whole payload.
    """
    start = tail.rfind(_ZIP_EOCD_SIGNATURE)
    if start < 0:
        return False
    record = tail[start : start + _ZIP_EOCD_SIZE]
    if len(record) != _ZIP_EOCD_SIZE:
        return False
    (comment_size,) = unpack("<H", record[20:22])
    return len(tail) - start >= _ZIP_EOCD_SIZE + comment_size


def _decrypt_stream_to(outfile: BinaryIO, chunks: Iterator[bytes]) -> bytes:
    """Write ``chunks`` to ``outfile`` and return the trailing bytes written.

    Keeps only the last ``_ZIP_MAX_TAIL_SIZE`` bytes so peak memory stays
    constant regardless of the payload size.
    """
    tail = bytearray()
    for chunk in chunks:
        outfile.write(chunk)
        tail.extend(chunk)
        if len(tail) > _ZIP_MAX_TAIL_SIZE:
            del tail[: len(tail) - _ZIP_MAX_TAIL_SIZE]
    return bytes(tail)


class _OleStreamReader:
    """Read an OLE stream lazily, one sector at a time.

    ``olefile.OleFileIO.openstream`` eagerly loads the entire stream into a
    BytesIO (see the ``FIXME`` on ``olefile.OleStream``), which dominates
    decryption peak memory for large ``EncryptedPackage`` streams.  This reader
    follows the FAT chain on demand while still exposing the ``seek``/``read``
    interface the decryption routines expect.
    """

    def __init__(self, ole: olefile.OleFileIO, name: str) -> None:
        sid = ole._find(name)
        entry = ole.direntries[sid]
        self._ole = ole
        self._size = entry.size
        self._start_sect = entry.isectStart
        self._sectorsize = ole.sectorsize
        self._fat = ole.fat
        self._pos = 0
        # Cursor: the FAT sector ``_cur_sect`` holds stream offset ``_cur_offset``.
        self._cur_sect = entry.isectStart
        self._cur_offset = 0

    def __enter__(self) -> _OleStreamReader:
        return self

    def __exit__(self, exc_type, exc_value, traceback) -> bool:
        return False

    def tell(self) -> int:
        return self._pos

    def seek(self, offset: int, whence: int = 0) -> int:
        if whence == 0:
            pos = offset
        elif whence == 1:
            pos = self._pos + offset
        elif whence == 2:
            pos = self._size + offset
        else:
            raise ValueError("invalid whence ({})".format(whence))
        if pos < 0:
            pos = 0
        self._pos = pos
        return pos

    def _advance_to(self, stream_offset: int) -> None:
        if stream_offset < self._cur_offset:
            # Rewind. The decryption routines only seek backwards to 0, so this
            # is cheap in practice.
            self._cur_sect = self._start_sect
            self._cur_offset = 0
        while stream_offset >= self._cur_offset + self._sectorsize:
            next_sect = self._fat[self._cur_sect] & 0xFFFFFFFF
            if not (0 <= next_sect < len(self._fat)):
                break
            self._cur_sect = next_sect
            self._cur_offset += self._sectorsize

    def read(self, n: int = -1) -> bytes:
        if n is None or n < 0:
            n = self._size - self._pos
        n = min(n, self._size - self._pos)
        if n <= 0:
            return b""

        self._advance_to(self._pos)
        parts = []
        remaining = n
        while remaining > 0:
            if not (0 <= self._cur_sect < len(self._fat)):
                break
            offset_in_sector = self._pos - self._cur_offset
            if offset_in_sector >= self._sectorsize:
                break
            self._ole.fp.seek(
                self._sectorsize * (self._cur_sect + 1) + offset_in_sector
            )
            want = min(remaining, self._sectorsize - offset_in_sector)
            data = self._ole.fp.read(want)
            if not data:
                break
            parts.append(data)
            self._pos += len(data)
            remaining -= len(data)
            if self._pos >= self._cur_offset + self._sectorsize:
                self._cur_sect = self._fat[self._cur_sect] & 0xFFFFFFFF
                self._cur_offset += self._sectorsize
        return b"".join(parts)


def _open_stream(ole: olefile.OleFileIO, name: str) -> BinaryIO:
    """Open ``name`` for streaming reads, falling back for mini-FAT streams.

    Large streams live in the regular FAT and can be read lazily; small streams
    use the mini-FAT, which ``_OleStreamReader`` does not implement, so delegate
    those (tiny) streams to ``olefile``.
    """
    sid = ole._find(name)
    entry = ole.direntries[sid]
    if entry.size >= ole.minisectorcutoff:
        return _OleStreamReader(ole, name)
    return ole.openstream(name)


def _is_ooxml(file):
    if not zipfile.is_zipfile(file):
        return False
    try:
        zfile = zipfile.ZipFile(file)
        with zfile.open("[Content_Types].xml") as stream:
            xml = parseString(stream.read())
            # Heuristic
            if (
                xml.documentElement.tagName == "Types"
                and xml.documentElement.namespaceURI
                == "http://schemas.openxmlformats.org/package/2006/content-types"
            ):
                return True
            else:
                return False
    except Exception:
        return False


def _parseinfo_standard(ole):
    (headerFlags,) = unpack("<I", ole.read(4))
    (encryptionHeaderSize,) = unpack("<I", ole.read(4))
    block = ole.read(encryptionHeaderSize)
    blob = io.BytesIO(block)
    header = _parse_encryptionheader(blob)
    block = ole.read()
    blob = io.BytesIO(block)
    algIdMap = {
        0x0000660E: "AES-128",
        0x0000660F: "AES-192",
        0x00006610: "AES-256",
    }
    verifier = _parse_encryptionverifier(
        blob, "AES" if header["algId"] & 0xFF00 == 0x6600 else "RC4"
    )  # TODO: Fix
    info = {
        "header": header,
        "verifier": verifier,
    }
    return info


def _parseinfo_agile(ole):
    ole.seek(8)
    data = ole.read()
    try:
        return _parse_agile_xml(data)
    except (ExpatError, IndexError, ValueError) as e:
        raise exceptions.ParseError("Malformed agile EncryptionInfo XML") from e


def _parse_agile_xml(data):
    xml = parseString(data)
    keyDataSalt = base64.b64decode(
        xml.getElementsByTagName("keyData")[0].getAttribute("saltValue")
    )
    keyDataHashAlgorithm = xml.getElementsByTagName("keyData")[0].getAttribute(
        "hashAlgorithm"
    )
    keyDataBlockSize = int(
        xml.getElementsByTagName("keyData")[0].getAttribute("blockSize")
    )
    encryptedHmacKey = base64.b64decode(
        xml.getElementsByTagName("dataIntegrity")[0].getAttribute("encryptedHmacKey")
    )
    encryptedHmacValue = base64.b64decode(
        xml.getElementsByTagName("dataIntegrity")[0].getAttribute("encryptedHmacValue")
    )
    password_node = xml.getElementsByTagNameNS(
        "http://schemas.microsoft.com/office/2006/keyEncryptor/password", "encryptedKey"
    )[0]
    spinValue = int(password_node.getAttribute("spinCount"))
    # [MS-OFFCRYPTO] 2.3.4.10 SpinCount: An unsigned integer that specifies the number of times to iterate on a hash of a password. It MUST NOT be greater than 10,000,000.
    # https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-offcrypto/87020a34-e73f-4139-99bc-bbdf6cf6fa55
    if not 0 <= spinValue <= 10_000_000:
        raise exceptions.DecryptionError("Agile spinCount must be between 0 and 10000000")
    encryptedKeyValue = base64.b64decode(
        password_node.getAttribute("encryptedKeyValue")
    )
    encryptedVerifierHashInput = base64.b64decode(
        password_node.getAttribute("encryptedVerifierHashInput")
    )
    encryptedVerifierHashValue = base64.b64decode(
        password_node.getAttribute("encryptedVerifierHashValue")
    )
    passwordSalt = base64.b64decode(password_node.getAttribute("saltValue"))
    passwordHashAlgorithm = password_node.getAttribute("hashAlgorithm")
    passwordKeyBits = int(password_node.getAttribute("keyBits"))
    info = {
        "keyDataSalt": keyDataSalt,
        "keyDataHashAlgorithm": keyDataHashAlgorithm,
        "keyDataBlockSize": keyDataBlockSize,
        "encryptedHmacKey": encryptedHmacKey,
        "encryptedHmacValue": encryptedHmacValue,
        "encryptedVerifierHashInput": encryptedVerifierHashInput,
        "encryptedVerifierHashValue": encryptedVerifierHashValue,
        "encryptedKeyValue": encryptedKeyValue,
        "spinValue": spinValue,
        "passwordSalt": passwordSalt,
        "passwordHashAlgorithm": passwordHashAlgorithm,
        "passwordKeyBits": passwordKeyBits,
    }
    return info


def _parseinfo(ole):
    versionMajor, versionMinor = unpack("<HH", ole.read(4))
    if versionMajor == 4 and versionMinor == 4:  # Agile
        return "agile", _parseinfo_agile(ole)
    elif versionMajor in [2, 3, 4] and versionMinor == 2:  # Standard
        return "standard", _parseinfo_standard(ole)
    elif versionMajor in [3, 4] and versionMinor == 3:  # Extensible
        raise exceptions.DecryptionError(
            "Unsupported EncryptionInfo version (Extensible Encryption)"
        )
    raise exceptions.DecryptionError(
        "Unsupported EncryptionInfo version ({}:{})".format(versionMajor, versionMinor)
    )


class OOXMLFile(base.BaseOfficeFile):
    """Return an OOXML file object.

    Examples:
        >>> with open("tests/inputs/example_password.docx", "rb") as f:
        ...     officefile = OOXMLFile(f)
        ...     officefile.load_key(password="Password1234_", verify_password=True)

        >>> with open("tests/inputs/example_password.docx", "rb") as f:
        ...     officefile = OOXMLFile(f)
        ...     officefile.load_key(password="0000", verify_password=True)
        Traceback (most recent call last):
            ...
        msoffcrypto.exceptions.InvalidKeyError: ...
    """

    def __init__(self, file):
        self.format = "ooxml"

        file.seek(0)  # TODO: Investigate the effect (required for olefile.isOleFile)

        # olefile cannot process non password protected ooxml files.
        # TODO: this code is duplicate of OfficeFile(). Merge?
        if olefile.isOleFile(file):
            ole = olefile.OleFileIO(file)
            self.file = ole

            try:
                with self.file.openstream("EncryptionInfo") as stream:
                    self.type, self.info = _parseinfo(stream)
            except IOError:
                raise exceptions.FileFormatError(
                    "Supposed to be an encrypted OOXML file, but no EncryptionInfo stream found"
                )

            logger.debug("OOXMLFile.type: {}".format(self.type))

            self.secret_key = None

            if self.type == "agile":
                # TODO: Support aliases?
                self.keyTypes = ("password", "private_key", "secret_key")
            elif self.type == "standard":
                self.keyTypes = ("password", "secret_key")
            elif self.type == "extensible":
                pass
        elif _is_ooxml(file):
            self.type = "plain"
            self.file = file
        else:
            raise exceptions.FileFormatError("Unsupported file format")

    def load_key(
        self, password=None, private_key=None, secret_key=None, verify_password=False
    ):
        """
        >>> with open("tests/outputs/ecma376standard_password_plain.docx", "rb") as f:
        ...     officefile = OOXMLFile(f)
        ...     officefile.load_key("1234")
        """
        if password:
            if self.type == "agile":
                self.secret_key = ECMA376Agile.makekey_from_password(
                    password,
                    self.info["passwordSalt"],
                    self.info["passwordHashAlgorithm"],
                    self.info["encryptedKeyValue"],
                    self.info["spinValue"],
                    self.info["passwordKeyBits"],
                )
                if verify_password:
                    verified = ECMA376Agile.verify_password(
                        password,
                        self.info["passwordSalt"],
                        self.info["passwordHashAlgorithm"],
                        self.info["encryptedVerifierHashInput"],
                        self.info["encryptedVerifierHashValue"],
                        self.info["spinValue"],
                        self.info["passwordKeyBits"],
                    )
                    if not verified:
                        raise exceptions.InvalidKeyError("Key verification failed")
            elif self.type == "standard":
                self.secret_key = ECMA376Standard.makekey_from_password(
                    password,
                    self.info["header"]["algId"],
                    self.info["header"]["algIdHash"],
                    self.info["header"]["providerType"],
                    self.info["header"]["keySize"],
                    self.info["verifier"]["saltSize"],
                    self.info["verifier"]["salt"],
                )
                if verify_password:
                    verified = ECMA376Standard.verifykey(
                        self.secret_key,
                        self.info["verifier"]["encryptedVerifier"],
                        self.info["verifier"]["encryptedVerifierHash"],
                    )
                    if not verified:
                        raise exceptions.InvalidKeyError("Key verification failed")
            elif self.type == "extensible":
                pass
            elif self.type == "plain":
                pass
        elif private_key:
            if self.type == "agile":
                self.secret_key = ECMA376Agile.makekey_from_privkey(
                    private_key, self.info["encryptedKeyValue"]
                )
            else:
                raise exceptions.DecryptionError(
                    "Unsupported key type for the encryption method"
                )
        elif secret_key:
            self.secret_key = secret_key
        else:
            raise exceptions.DecryptionError("No key specified")

    def decrypt(self, outfile, verify_integrity=False):
        """
        >>> from msoffcrypto import exceptions
        >>> from io import BytesIO; outfile = BytesIO()
        >>> with open("tests/outputs/ecma376standard_password_plain.docx", "rb") as f:
        ...     officefile = OOXMLFile(f)
        ...     officefile.load_key("1234")
        ...     officefile.decrypt(outfile)
        Traceback (most recent call last):
        msoffcrypto.exceptions.DecryptionError: Document is not encrypted
        """
        if self.type == "agile":
            if verify_integrity:
                with self.file.openstream("EncryptedPackage") as stream:
                    verified = ECMA376Agile.verify_integrity(
                        self.secret_key,
                        self.info["keyDataSalt"],
                        self.info["keyDataHashAlgorithm"],
                        self.info["keyDataBlockSize"],
                        self.info["encryptedHmacKey"],
                        self.info["encryptedHmacValue"],
                        stream,
                    )
                    if not verified:
                        raise exceptions.InvalidKeyError(
                            "Payload integrity verification failed"
                        )

            with _open_stream(self.file, "EncryptedPackage") as stream:
                tail = _decrypt_stream_to(
                    outfile,
                    ECMA376Agile.decrypt_stream(
                        self.secret_key,
                        self.info["keyDataSalt"],
                        self.info["keyDataHashAlgorithm"],
                        stream,
                    ),
                )
        elif self.type == "standard":
            with _open_stream(self.file, "EncryptedPackage") as stream:
                tail = _decrypt_stream_to(
                    outfile,
                    ECMA376Standard.decrypt_stream(self.secret_key, stream),
                )
        elif self.type == "plain":
            raise exceptions.DecryptionError("Document is not encrypted")
        else:
            raise exceptions.DecryptionError("Unsupported encryption method")

        # If the file is successfully decrypted, there must be a valid OOXML file, i.e. a valid zip file
        if not _is_zipfile_tail(tail):
            raise exceptions.InvalidKeyError(
                "The file could not be decrypted with this password"
            )

    def encrypt(self, password, outfile):
        """
        >>> from msoffcrypto.format.ooxml import OOXMLFile
        >>> from io import BytesIO; outfile = BytesIO()
        >>> with open("tests/outputs/example.docx", "rb") as f:
        ...     officefile = OOXMLFile(f)
        ...     officefile.encrypt("1234", outfile)
        """
        if self.is_encrypted():
            raise exceptions.EncryptionError("File is already encrypted")

        self.file.seek(0)

        buf = ECMA376Agile.encrypt(password, self.file)

        if not olefile.isOleFile(buf):
            raise exceptions.EncryptionError("Unable to encrypt this file")

        outfile.write(buf)

    def is_encrypted(self):
        """
        >>> with open("tests/inputs/example_password.docx", "rb") as f:
        ...     officefile = OOXMLFile(f)
        ...     officefile.is_encrypted()
        True
        >>> with open("tests/outputs/ecma376standard_password_plain.docx", "rb") as f:
        ...     officefile = OOXMLFile(f)
        ...     officefile.is_encrypted()
        False
        """
        # Heuristic
        if self.type == "plain":
            return False
        elif isinstance(self.file, olefile.OleFileIO):
            return True
        else:
            return False
