import os
import aiosqlite
from datetime import datetime, timezone
from typing import Optional, Dict, Any, List


class Database:
    def __init__(self, db_path: str = "data/sentinel.db"):
        self.db_path = db_path
        self._conn: Optional[aiosqlite.Connection] = None

    async def connect(self) -> None:
        os.makedirs(os.path.dirname(self.db_path), exist_ok=True)
        self._conn = await aiosqlite.connect(self.db_path)
        self._conn.row_factory = aiosqlite.Row
        await self._conn.execute("PRAGMA journal_mode=WAL;")
        await self._conn.execute("PRAGMA foreign_keys=ON;")
        await self._create_tables()

    async def close(self) -> None:
        if self._conn:
            await self._conn.close()

    async def _create_tables(self) -> None:
        assert self._conn is not None
        await self._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS guild_settings (
                guild_id INTEGER PRIMARY KEY,
                log_channel_id INTEGER DEFAULT NULL,
                quarantine_role_id INTEGER DEFAULT NULL,
                quarantine_channel_id INTEGER DEFAULT NULL,
                antinuke_enabled INTEGER DEFAULT 1,
                antiraid_enabled INTEGER DEFAULT 1,
                antispam_enabled INTEGER DEFAULT 1,
                account_age_filter INTEGER DEFAULT 1,
                min_account_days INTEGER DEFAULT 7,
                raid_join_threshold INTEGER DEFAULT 7,
                raid_time_window INTEGER DEFAULT 15
            );

            CREATE TABLE IF NOT EXISTS whitelist (
                guild_id INTEGER NOT NULL,
                target_id INTEGER NOT NULL,
                target_type TEXT NOT NULL CHECK(target_type IN ('user', 'role')),
                PRIMARY KEY (guild_id, target_id)
            );

            CREATE TABLE IF NOT EXISTS warns (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                guild_id INTEGER NOT NULL,
                user_id INTEGER NOT NULL,
                moderator_id INTEGER NOT NULL,
                reason TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            """
        )
        await self._conn.commit()

    async def ensure_guild(self, guild_id: int) -> Dict[str, Any]:
        assert self._conn is not None
        await self._conn.execute(
            "INSERT OR IGNORE INTO guild_settings (guild_id) VALUES (?)",
            (guild_id,),
        )
        await self._conn.commit()
        async with self._conn.execute(
            "SELECT * FROM guild_settings WHERE guild_id = ?",
            (guild_id,),
        ) as cursor:
            row = await cursor.fetchone()
            return dict(row) if row else {}

    async def update_setting(self, guild_id: int, column: str, value: Any) -> None:
        allowed_columns = {
            "log_channel_id",
            "quarantine_role_id",
            "quarantine_channel_id",
            "antinuke_enabled",
            "antiraid_enabled",
            "antispam_enabled",
            "account_age_filter",
            "min_account_days",
            "raid_join_threshold",
            "raid_time_window",
        }
        if column not in allowed_columns:
            raise ValueError(f"Недопустимое поле настройки: {column}")

        await self.ensure_guild(guild_id)
        assert self._conn is not None
        await self._conn.execute(
            f"UPDATE guild_settings SET {column} = ? WHERE guild_id = ?",
            (value, guild_id),
        )
        await self._conn.commit()

    # --- Whitelist ---

    async def add_whitelist(self, guild_id: int, target_id: int, target_type: str) -> bool:
        await self.ensure_guild(guild_id)
        assert self._conn is not None
        cursor = await self._conn.execute(
            "INSERT OR IGNORE INTO whitelist (guild_id, target_id, target_type) VALUES (?, ?, ?)",
            (guild_id, target_id, target_type),
        )
        await self._conn.commit()
        return cursor.rowcount > 0

    async def remove_whitelist(self, guild_id: int, target_id: int) -> bool:
        assert self._conn is not None
        cursor = await self._conn.execute(
            "DELETE FROM whitelist WHERE guild_id = ? AND target_id = ?",
            (guild_id, target_id),
        )
        await self._conn.commit()
        return cursor.rowcount > 0

    async def get_whitelist(self, guild_id: int) -> List[Dict[str, Any]]:
        assert self._conn is not None
        async with self._conn.execute(
            "SELECT target_id, target_type FROM whitelist WHERE guild_id = ?",
            (guild_id,),
        ) as cursor:
            rows = await cursor.fetchall()
            return [dict(row) for row in rows]

    async def is_whitelisted(self, guild_id: int, user_id: int, role_ids: List[int]) -> bool:
        assert self._conn is not None
        if not role_ids:
            query = "SELECT 1 FROM whitelist WHERE guild_id = ? AND target_id = ? LIMIT 1"
            params = (guild_id, user_id)
        else:
            placeholders = ",".join("?" for _ in role_ids)
            query = (
                f"SELECT 1 FROM whitelist WHERE guild_id = ? "
                f"AND (target_id = ? OR target_id IN ({placeholders})) LIMIT 1"
            )
            params = (guild_id, user_id, *role_ids)

        async with self._conn.execute(query, params) as cursor:
            return await cursor.fetchone() is not None

    # --- Warns ---

    async def add_warn(self, guild_id: int, user_id: int, moderator_id: int, reason: str) -> int:
        await self.ensure_guild(guild_id)
        assert self._conn is not None
        created_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        await self._conn.execute(
            "INSERT INTO warns (guild_id, user_id, moderator_id, reason, created_at) VALUES (?, ?, ?, ?, ?)",
            (guild_id, user_id, moderator_id, reason, created_at),
        )
        await self._conn.commit()

        async with self._conn.execute(
            "SELECT COUNT(*) FROM warns WHERE guild_id = ? AND user_id = ?",
            (guild_id, user_id),
        ) as cursor:
            row = await cursor.fetchone()
            return int(row[0]) if row else 1

    async def get_warns(self, guild_id: int, user_id: int) -> List[Dict[str, Any]]:
        assert self._conn is not None
        async with self._conn.execute(
            "SELECT id, moderator_id, reason, created_at FROM warns WHERE guild_id = ? AND user_id = ? ORDER BY id ASC",
            (guild_id, user_id),
        ) as cursor:
            rows = await cursor.fetchall()
            return [dict(row) for row in rows]

    async def remove_warn_by_id(self, guild_id: int, warn_id: int) -> bool:
        assert self._conn is not None
        cursor = await self._conn.execute(
            "DELETE FROM warns WHERE guild_id = ? AND id = ?",
            (guild_id, warn_id),
        )
        await self._conn.commit()
        return cursor.rowcount > 0

    async def clear_warns(self, guild_id: int, user_id: int) -> int:
        assert self._conn is not None
        cursor = await self._conn.execute(
            "DELETE FROM warns WHERE guild_id = ? AND user_id = ?",
            (guild_id, user_id),
        )
        await self._conn.commit()
        return cursor.rowcount
