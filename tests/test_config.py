"""Settings from daygle_mail_archiver.conf and the environment.

The database container reads the login with its own script (db/entrypoint.sh),
so these tests also check that both read the same values.
"""
import os
import subprocess
import sys
from pathlib import Path

import pytest
from sqlalchemy.engine import make_url

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from shared.config import Config  # noqa: E402

DB_VARS = ("DB_DSN", "POSTGRES_DB", "POSTGRES_USER", "POSTGRES_PASSWORD", "POSTGRES_HOST", "POSTGRES_PORT")
OTHER_VARS = ("SESSION_SECRET", "IMAP_PASSWORD_KEY", "CLAMAV_QUARANTINE_KEY")


@pytest.fixture
def load(tmp_path, monkeypatch):
    for var in (*DB_VARS, *OTHER_VARS):
        monkeypatch.delenv(var, raising=False)

    def _load(conf=None, **env):
        if conf is not None:
            (tmp_path / "daygle_mail_archiver.conf").write_text(conf, encoding="utf-8")
        for name, value in env.items():
            monkeypatch.setenv(name, value)
        return Config([tmp_path])
    return _load


@pytest.fixture
def container_login(tmp_path):
    """The name, user and password that the database container is started with."""
    stubs = tmp_path / "bin"
    stubs.mkdir()
    start = stubs / "docker-entrypoint.sh"
    start.write_text('#!/bin/sh\nprintf "%s\\n" "$POSTGRES_DB" "$POSTGRES_USER" "$POSTGRES_PASSWORD"\n')
    start.chmod(0o755)

    def _login():
        env = {
            **os.environ,
            "PATH": f"{stubs}:{os.environ['PATH']}",
            "PGDATA": str(tmp_path / "no-database-yet"),
            "CONF_FILE": str(tmp_path / "daygle_mail_archiver.conf"),
        }
        output = subprocess.run(
            ["bash", str(ROOT / "db" / "entrypoint.sh"), "postgres"],
            env=env, capture_output=True, text=True, check=True,
        ).stdout
        return output.splitlines()
    return _login


def _login_of(config):
    url = make_url(config.require("DB_DSN"))
    return [url.database, url.username, url.password]


@pytest.mark.parametrize("written, meant", [
    ("plain", "plain"),
    ("100%sure", "100%sure"),
    ("50%", "50%"),
    ("50%%", "50%"),          # the only spelling that used to work
    ("a%%b%c", "a%b%c"),
    ("with space+plus", "with space+plus"),
    ("a=b:c@d/e#f;g", "a=b:c@d/e#f;g"),
    ("it's \"odd\" $HOME \\n `x` & é", "it's \"odd\" $HOME \\n `x` & é"),
])
def test_passwords_are_read_as_written(load, container_login, written, meant):
    config = load(f"[database]\nname = mail\nuser = archiver\npassword = {written}\n")

    assert _login_of(config) == ["mail", "archiver", meant]
    assert container_login() == ["mail", "archiver", meant]


@pytest.mark.parametrize("conf", [
    None,
    "",
    "[security]\npassword = no\nname = no\n",
    "[database]\n# password = no\n; user = no\nname =\n",
    "[Database]\npassword = no\n",
])
def test_defaults(load, container_login, conf):
    expected = ["daygle_mail_archiver", "daygle_mail_archiver", "change_me"]
    config = load(conf)

    assert _login_of(config) == expected
    assert make_url(config.require("DB_DSN")).host == "db"
    assert container_login() == expected


def test_file_layouts(load, container_login):
    config = load(
        "[security]\nname = no\n[database]\r\nName=mail\r\n  # note\n\nUSER :  archiver  \n"
        "password\t=\tsecret\t\nhost = pg.example.com\nport = 6432\n[other]\nuser = no\n"
    )

    assert _login_of(config) == ["mail", "archiver", "secret"]
    url = make_url(config.require("DB_DSN"))
    assert (url.host, url.port) == ("pg.example.com", 6432)
    assert container_login() == ["mail", "archiver", "secret"]


def test_environment_wins_per_setting_and_empty_values_do_not_count(load, container_login):
    config = load(
        "[database]\nname = mail\nuser = archiver\npassword = conf\nhost = other\n",
        POSTGRES_PASSWORD="50%% env", POSTGRES_USER="", DB_DSN="",
    )

    assert _login_of(config) == ["mail", "archiver", "50%% env"]
    assert make_url(config.require("DB_DSN")).host == "other"
    assert container_login() == ["mail", "archiver", "50%% env"]


def test_dsn_from_the_environment_wins(load):
    config = load("[database]\npassword = conf\n", DB_DSN="sqlite://", POSTGRES_USER="someone")
    assert config.require("DB_DSN") == "sqlite://"


def test_percent_signs_in_keys(load):
    config = load("[security]\nsession_secret = a%b%%c\nimap_password_key = a%%b\n")
    assert config.require("SESSION_SECRET") == "a%b%c"
    assert config.require("IMAP_PASSWORD_KEY") == "a%b"
    with pytest.raises(RuntimeError):
        config.require("CLAMAV_QUARANTINE_KEY")
