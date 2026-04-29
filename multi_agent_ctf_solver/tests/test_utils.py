import re

from ctf_solver.utils import find_flags_in_text, try_base64_decode, decode_text_lossy, rot_n


def test_base64_decode():
    decoded = try_base64_decode("ZmxhZ3tkZW1vfQ==")
    assert decoded is not None
    assert decode_text_lossy(decoded) == "flag{demo}"


def test_flag_regex():
    flags = find_flags_in_text("abc flag{hello_world} xyz", re.compile(r"flag\{[^}]+\}"))
    assert "flag{hello_world}" in flags


def test_rot():
    assert rot_n("uryyb", 13) == "hello"
