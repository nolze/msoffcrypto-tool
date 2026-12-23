import os
import subprocess
import sys
from pathlib import Path


def test_cli():
    bash = "bash"
    if sys.platform == "win32":
        # Use Git Bash instead of the Windows Subsystem for Linux launcher.
        bash = Path(os.environ["ProgramFiles"]) / "Git" / "bin" / "bash.exe"

    subprocess.run([bash, "test_cli.sh", sys.executable], cwd=Path(__file__).parent, check=True)


def run_cli(*args):
    return subprocess.run([sys.executable, "-m", "msoffcrypto", *args], capture_output=True)


def test_preserve_files_on_failure(tmp_path):
    source = tmp_path / "encrypted.docx"
    data = (Path(__file__).parent / "inputs/example_password.docx").read_bytes()
    source.write_bytes(data)
    target = tmp_path / "output.docx"
    target.write_bytes(b"existing")
    for args in [
        ("-t", source, target),
        ("-e", "-t", source),
        ("-t",),
        ("-p", "wrong", source, source),
        ("-p", "wrong", source, target),
        ("-p", "wrong", target, source),
    ]:
        result = run_cli(*args)
        assert result.returncode != 0
        assert source.read_bytes() == data
        assert target.read_bytes() == b"existing"
    assert set(tmp_path.iterdir()) == {source, target}


def test_output_aliases(tmp_path):
    source = Path(__file__).parent / "inputs/example_password.docx"
    copy = tmp_path / "copy"
    copy.write_bytes(source.read_bytes())
    alias = tmp_path / "alias"
    alias.hardlink_to(copy)
    assert run_cli("-p", "Password1234_", copy, alias).returncode != 0
    assert copy.read_bytes() == source.read_bytes()
    if sys.platform != "win32":
        link = tmp_path / "link"
        link.symlink_to(copy)
        assert run_cli("-p", "Password1234_", copy, link).returncode != 0
        assert copy.read_bytes() == source.read_bytes()


def test_output_destinations(tmp_path):
    source = Path(__file__).parent / "inputs/example_password.docx"
    expected = (Path(__file__).parent / "outputs/example.docx").read_bytes()
    target = tmp_path / "output"
    target.write_bytes(b"existing")
    target.chmod(0o600)
    mode = target.stat().st_mode
    args = ("-p", "Password1234_", source)
    assert run_cli(*args, target).returncode == 0
    assert target.read_bytes() == expected
    assert target.stat().st_mode == mode
    assert run_cli(*args).stdout == run_cli(*args, "-").stdout == expected


def test_standard_logs_exclude_secrets(caplog):
    import logging

    from msoffcrypto import OfficeFile

    source = Path(__file__).parent / "inputs/ecma376standard_password.docx"
    password = "Password1234_"
    with source.open("rb") as stream, caplog.at_level(logging.DEBUG):
        document = OfficeFile(stream)
        document.load_key(password=password, verify_password=True)
    result = run_cli("-v", "-p", password, source)
    assert result.returncode == 0
    for log in (caplog.text, result.stderr.decode()):
        assert password not in log
        assert repr(document.secret_key) not in log
    assert b"wrong-password" not in run_cli("-v", "-p", "wrong-password", source).stderr


def test_new_output_respects_umask(tmp_path):
    source = Path(__file__).parent / "inputs/example_password.docx"
    reference = tmp_path / "reference"
    reference.touch()
    target = tmp_path / "output"
    assert run_cli("-p", "Password1234_", source, target).returncode == 0
    assert target.stat().st_mode == reference.stat().st_mode
