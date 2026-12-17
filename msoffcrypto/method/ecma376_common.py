import io
from struct import unpack

from msoffcrypto import exceptions


def read_package_size(stream):
    """Read the 64-bit StreamSize and check that the AES payload can hold it."""
    stream.seek(0)
    header = stream.read(8)
    if len(header) != 8:
        raise exceptions.ParseError("Incomplete EncryptedPackage header")
    (size,) = unpack("<Q", header)
    payload_size = stream.seek(0, io.SEEK_END) - 8
    if payload_size % 16 or payload_size < size:
        raise exceptions.ParseError("Invalid EncryptedPackage payload length")
    stream.seek(8)
    return size
