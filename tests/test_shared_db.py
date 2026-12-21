"""Regression tests for shared/db.py result materialization and RETURNING."""

from shared.db import Database


def _database(tmp_path) -> Database:
    return Database(f"sqlite:///{tmp_path / 'test.db'}")


def test_execute_materializes_returning_rows(tmp_path):
    db = _database(tmp_path)
    db.execute("CREATE TABLE items (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT)")

    result = db.execute(
        "INSERT INTO items (name) VALUES (:name) RETURNING id",
        {"name": "first"},
    )

    # Rows must still be readable after the transaction/connection closed.
    row = result.fetchone()
    assert row[0] == 1
    assert result.rowcount == 1


def test_query_materializes_returning_mappings(tmp_path):
    db = _database(tmp_path)
    db.execute("CREATE TABLE items (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT)")

    result = db.query(
        "INSERT INTO items (name) VALUES (:name) RETURNING id, name",
        {"name": "second"},
    )

    rows = result.mappings().all()
    assert [dict(row) for row in rows] == [{"id": 1, "name": "second"}]
    assert result.fetchall()[0]["name"] == "second"
    assert result.fetchone()["id"] == 1
    assert result.rowcount == 1


def test_query_delete_returning_reports_rowcount(tmp_path):
    db = _database(tmp_path)
    db.execute("CREATE TABLE items (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT)")
    db.execute("INSERT INTO items (name) VALUES (:name)", {"name": "one"})
    db.execute("INSERT INTO items (name) VALUES (:name)", {"name": "two"})

    result = db.query(
        "DELETE FROM items WHERE name = :name RETURNING id",
        {"name": "one"},
    )

    rows = result.all()
    assert [row["id"] for row in rows] == [1]
    assert result.rowcount == 1


def test_execute_update_without_returning_keeps_rowcount(tmp_path):
    db = _database(tmp_path)
    db.execute("CREATE TABLE items (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT)")
    db.execute("INSERT INTO items (name) VALUES (:name)", {"name": "one"})

    result = db.execute(
        "UPDATE items SET name = :new WHERE name = :old",
        {"old": "one", "new": "updated"},
    )

    assert result.fetchone() is None
    assert result.fetchall() == []
    assert result.rowcount == 1
