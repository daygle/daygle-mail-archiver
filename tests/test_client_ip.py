"""The client address comes from X-Forwarded-For only behind a trusted proxy."""
import ipaddress
import os
import sys
from pathlib import Path

import pytest
from starlette.requests import Request

os.environ.setdefault("DB_DSN", "sqlite://")
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "api"))

from src.utils import web  # noqa: E402


def _request(peer, *forwarded):
    return Request({
        "type": "http",
        "client": (peer, 1234) if peer else None,
        "headers": [(b"x-forwarded-for", value.encode()) for value in forwarded],
    })


@pytest.fixture
def trust(monkeypatch):
    def _trust(*networks):
        monkeypatch.setattr(web, "_trusted_proxies", [ipaddress.ip_network(n) for n in networks])
    return _trust


def test_header_is_ignored_without_trusted_proxies(trust):
    trust()
    assert web.get_client_ip(_request("203.0.113.9", "1.2.3.4")) == "203.0.113.9"


def test_header_is_ignored_from_other_addresses(trust):
    trust("172.18.0.1")
    assert web.get_client_ip(_request("172.18.0.7", "1.2.3.4")) == "172.18.0.7"


def test_forged_entries_before_the_proxys_own_are_ignored(trust):
    trust("172.18.0.0/16")
    assert web.get_client_ip(_request("172.18.0.1", "1.2.3.4, 203.0.113.9")) == "203.0.113.9"
    assert web.get_client_ip(_request("172.18.0.1", "1.2.3.4", "203.0.113.9")) == "203.0.113.9"


def test_chained_trusted_proxies_are_skipped(trust):
    trust("172.18.0.1", "10.0.0.0/8")
    assert web.get_client_ip(_request("172.18.0.1", "6.6.6.6, 203.0.113.9, 10.0.0.5")) == "203.0.113.9"


@pytest.mark.parametrize("header, expected", [
    ("203.0.113.9:5123", "203.0.113.9"),
    ("[2001:db8::7]:443", "2001:db8::7"),
    ("2001:db8::7", "2001:db8::7"),
    ("::ffff:203.0.113.9", "203.0.113.9"),
    ("not-an-address", "172.18.0.1"),
    ("", "172.18.0.1"),
])
def test_forwarded_address_formats(trust, header, expected):
    trust("172.18.0.1")
    assert web.get_client_ip(_request("172.18.0.1", header)) == expected


def test_missing_header_or_client(trust):
    trust("172.18.0.1")
    assert web.get_client_ip(_request("172.18.0.1")) == "172.18.0.1"
    assert web.get_client_ip(_request("::ffff:172.18.0.1", "203.0.113.9")) == "203.0.113.9"
    assert web.get_client_ip(_request(None, "203.0.113.9")) == "unknown"
    assert web.get_client_ip(_request("testclient", "203.0.113.9")) == "testclient"


def test_trusted_proxies_setting_skips_invalid_entries(monkeypatch):
    monkeypatch.setattr(web, "get_config", lambda key: " 172.18.0.1, nonsense ,10.1.2.3/8,, fd00::/8")
    assert [str(n) for n in web._load_trusted_proxies()] == ["172.18.0.1/32", "10.0.0.0/8", "fd00::/8"]
