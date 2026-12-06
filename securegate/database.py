from __future__ import annotations

from collections.abc import Sequence
from typing import Any

import mysql.connector
from mysql.connector import MySQLConnection

from securegate.config import DB_CONFIG


class Database:
    """Parameterized MySQL access with nested transaction support."""

    def __init__(self) -> None:
        self.connection: MySQLConnection = mysql.connector.connect(**DB_CONFIG)
        self._tx_depth = 0

    def close(self) -> None:
        self.connection.close()

    def fetch_one(self, sql: str, params: Sequence[Any] = ()) -> dict[str, Any] | None:
        cursor = self.connection.cursor(dictionary=True)
        try:
            cursor.execute(sql, tuple(params))
            return cursor.fetchone()
        finally:
            cursor.close()

    def fetch_all(self, sql: str, params: Sequence[Any] = ()) -> list[dict[str, Any]]:
        cursor = self.connection.cursor(dictionary=True)
        try:
            cursor.execute(sql, tuple(params))
            return list(cursor.fetchall())
        finally:
            cursor.close()

    def execute(self, sql: str, params: Sequence[Any] = ()) -> int:
        cursor = self.connection.cursor()
        try:
            cursor.execute(sql, tuple(params))
            if self._tx_depth == 0:
                self.connection.commit()
            return cursor.rowcount
        finally:
            cursor.close()

    def insert(self, sql: str, params: Sequence[Any] = ()) -> int:
        cursor = self.connection.cursor()
        try:
            cursor.execute(sql, tuple(params))
            if self._tx_depth == 0:
                self.connection.commit()
            return int(cursor.lastrowid)
        finally:
            cursor.close()

    def begin(self) -> None:
        if self._tx_depth == 0:
            self.connection.start_transaction()
        else:
            cursor = self.connection.cursor()
            try:
                cursor.execute(f"SAVEPOINT sg_sp_{self._tx_depth}")
            finally:
                cursor.close()
        self._tx_depth += 1

    def commit(self) -> None:
        if self._tx_depth <= 0:
            return
        self._tx_depth -= 1
        if self._tx_depth == 0:
            self.connection.commit()
        else:
            cursor = self.connection.cursor()
            try:
                cursor.execute(f"RELEASE SAVEPOINT sg_sp_{self._tx_depth}")
            finally:
                cursor.close()

    def rollback(self) -> None:
        if self._tx_depth <= 0:
            return
        self._tx_depth -= 1
        if self._tx_depth == 0:
            self.connection.rollback()
        else:
            cursor = self.connection.cursor()
            try:
                cursor.execute(f"ROLLBACK TO SAVEPOINT sg_sp_{self._tx_depth}")
            finally:
                cursor.close()
