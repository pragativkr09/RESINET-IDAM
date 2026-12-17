"""
RESINET-IDAM: MySQL Connection Pool & Safe Query Execution
Strictly uses MySQL via mysql-connector-python. Never falls back to SQLite.
"""

from contextlib import contextmanager
import os
from pathlib import Path
from typing import Any, Dict, Generator, List, Optional, Tuple
import mysql.connector
from mysql.connector import pooling, Error as MySQLError

from backend.core.config import settings
from backend.core.logging_config import get_logger

logger = get_logger(__name__)


class MySQLDatabase:
    def __init__(self) -> None:
        self._pool: Optional[pooling.MySQLConnectionPool] = None

    def _init_pool(self) -> pooling.MySQLConnectionPool:
        if self._pool is None:
            pool_kwargs: Dict[str, Any] = {
                "pool_name": "resinet_pool",
                "pool_size": 20,
                "pool_reset_session": False,
                "host": settings.MYSQL_HOST,
                "port": settings.MYSQL_PORT,
                "user": settings.MYSQL_USER,
                "password": settings.MYSQL_PASSWORD,
                "database": settings.MYSQL_DATABASE,
                "connect_timeout": 15,
                "autocommit": False,
            }
            if settings.MYSQL_SSL_CA.strip():
                pool_kwargs["ssl_ca"] = settings.MYSQL_SSL_CA.strip()
                pool_kwargs["ssl_verify_cert"] = True
            elif settings.MYSQL_SSL_REQUIRED:
                pool_kwargs["ssl_disabled"] = False
                for candidate in ("/etc/ssl/certs/ca-certificates.crt", "/etc/ssl/cert.pem"):
                    if Path(candidate).exists():
                        pool_kwargs["ssl_ca"] = candidate
                        pool_kwargs["ssl_verify_cert"] = True
                        break
                else:
                    try:
                        import certifi

                        ca_file = certifi.where()
                        if os.path.exists(ca_file):
                            pool_kwargs["ssl_ca"] = ca_file
                            pool_kwargs["ssl_verify_cert"] = True
                    except Exception:
                        pass
            self._pool = pooling.MySQLConnectionPool(**pool_kwargs)
        return self._pool

    @contextmanager
    def connection(self) -> Generator[mysql.connector.MySQLConnection, None, None]:
        pool = self._init_pool()
        conn = pool.get_connection()
        try:
            conn.ping(reconnect=True, attempts=1, delay=0)
            yield conn
            conn.commit()
        except Exception:
            try:
                conn.rollback()
            except Exception:
                pass
            raise
        finally:
            conn.close()

    def fetch_one(self, query: str, params: Tuple[Any, ...] = ()) -> Optional[Dict[str, Any]]:
        with self.connection() as conn:
            cursor = conn.cursor(dictionary=True)
            try:
                cursor.execute(query, params)
                return cursor.fetchone()
            finally:
                cursor.close()

    def fetch_all(self, query: str, params: Tuple[Any, ...] = ()) -> List[Dict[str, Any]]:
        with self.connection() as conn:
            cursor = conn.cursor(dictionary=True)
            try:
                cursor.execute(query, params)
                return cursor.fetchall()
            finally:
                cursor.close()

    def execute(self, query: str, params: Tuple[Any, ...] = ()) -> int:
        with self.connection() as conn:
            cursor = conn.cursor()
            try:
                cursor.execute(query, params)
                return cursor.lastrowid if cursor.lastrowid else cursor.rowcount
            finally:
                cursor.close()

    def execute_many(self, query: str, params_seq: List[Tuple[Any, ...]]) -> int:
        if not params_seq:
            return 0
        with self.connection() as conn:
            cursor = conn.cursor()
            try:
                cursor.executemany(query, params_seq)
                return cursor.rowcount
            finally:
                cursor.close()

    def check_health(self) -> Dict[str, Any]:
        try:
            row = self.fetch_one("SELECT VERSION() AS version, DATABASE() AS db_name")
            return {
                "connected": True,
                "engine": "MySQL",
                "version": row["version"] if row else "unknown",
                "database": row["db_name"] if row else settings.MYSQL_DATABASE,
                "host": settings.MYSQL_HOST,
                "port": settings.MYSQL_PORT,
            }
        except MySQLError as exc:
            logger.warning("MySQL health check failed: %s", exc.msg)
            return {
                "connected": False,
                "engine": "MySQL",
                "database": settings.MYSQL_DATABASE,
                "host": settings.MYSQL_HOST,
                "port": settings.MYSQL_PORT,
                "error": "Database unreachable or authentication failed",
            }
        except Exception:
            return {
                "connected": False,
                "engine": "MySQL",
                "database": settings.MYSQL_DATABASE,
                "host": settings.MYSQL_HOST,
                "port": settings.MYSQL_PORT,
                "error": "Database connection error",
            }


db = MySQLDatabase()
