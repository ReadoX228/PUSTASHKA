import asyncio
import logging
import os
import re
import signal
import sys
import time
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Union

import aiosqlite
import discord
from discord import app_commands
from discord.ext import commands
from dotenv import load_dotenv

load_dotenv()

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger("SentinelBot")

# Супер-администраторы бота (полный доступ ко всем командам + иммунитет от защиты)
BOT_SUPER_ADMINS = {1462366631765213277}

DANGEROUS_PERMISSIONS = (
    "administrator",
    "ban_members",
    "kick_members",
    "manage_channels",
    "manage_roles",
    "manage_webhooks",
)

INVITE_REGEX = re.compile(
    r"(?:https?://)?(?:www\.)?(?:discord\.(?:gg|io|me|li)|discordapp\.com/invite|discord\.com/invite)/[a-zA-Z0-9\-]+",
    re.IGNORECASE,
)

DURATION_REGEX = re.compile(r"^(\d+)\s*([smhdw])$", re.IGNORECASE)
MAX_TIMEOUT_SECONDS = 28 * 24 * 3600


def is_super_admin(user_id: int) -> bool:
    return user_id in BOT_SUPER_ADMINS


def has_full_bot_access(guild: discord.Guild, user: Union[discord.User, discord.Member]) -> bool:
    return user.id == guild.owner_id or is_super_admin(user.id)


def parse_duration(duration_str: str) -> Optional[timedelta]:
    match = DURATION_REGEX.match(duration_str.strip())
    if not match:
        return None
    value = int(match.group(1))
    unit = match.group(2).lower()
    if value <= 0:
        return None
    multipliers = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}
    total_seconds = value * multipliers[unit]
    if total_seconds > MAX_TIMEOUT_SECONDS:
        return None
    return timedelta(seconds=total_seconds)


# =============================================================================
# БАЗА ДАННЫХ (SQLite)
# =============================================================================


class Database:
    def __init__(self, db_path: str = "sentinel.db"):
        self.db_path = db_path
        self._conn: Optional[aiosqlite.Connection] = None

    async def connect(self) -> None:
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


# =============================================================================
# ВСПОМОГАТЕЛЬНЫЕ ФУНКЦИИ (ИЕРАРХИЯ, ЛОГИ, КАРАНТИН)
# =============================================================================


def can_bot_act_on(guild: discord.Guild, target: discord.Member) -> bool:
    if target.id == guild.owner_id or target.id == guild.me.id or is_super_admin(target.id):
        return False
    return guild.me.top_role > target.top_role


async def is_trusted(bot: "SentinelBot", guild: discord.Guild, member: Optional[discord.Member]) -> bool:
    if member is None:
        return False
    if has_full_bot_access(guild, member) or member.id == guild.me.id:
        return True
    role_ids = [r.id for r in member.roles if not r.is_default()]
    return await bot.db.is_whitelisted(guild.id, member.id, role_ids)


async def send_log(
    bot: "SentinelBot",
    guild: discord.Guild,
    title: str,
    description: str,
    color: discord.Color = discord.Color.red(),
) -> None:
    settings = await bot.db.ensure_guild(guild.id)
    log_channel_id = settings.get("log_channel_id")
    if not log_channel_id:
        return

    channel = guild.get_channel(log_channel_id)
    if not isinstance(channel, discord.TextChannel):
        return

    perms = channel.permissions_for(guild.me)
    if not (perms.send_messages and perms.embed_links):
        return

    embed = discord.Embed(
        title=title,
        description=description,
        color=color,
        timestamp=datetime.now(timezone.utc),
    )
    embed.set_footer(text=f"Server ID: {guild.id}")

    try:
        await channel.send(embed=embed)
    except discord.HTTPException as e:
        logger.warning(f"[{guild.id}] Не удалось отправить лог: {e}")


async def quarantine_member(
    bot: "SentinelBot",
    guild: discord.Guild,
    member: discord.Member,
    reason: str,
) -> bool:
    if not can_bot_act_on(guild, member):
        await send_log(
            bot,
            guild,
            "⚠️ Ошибка иерархии ролей",
            f"Не удалось изолировать {member.mention} (`{member.id}`). "
            f"Роль бота ниже или равна высшей роли пользователя.\n**Причина:** {reason}",
            color=discord.Color.orange(),
        )
        return False

    settings = await bot.db.ensure_guild(guild.id)
    q_role_id = settings.get("quarantine_role_id")
    q_role = guild.get_role(q_role_id) if q_role_id else None

    if not q_role or q_role >= guild.me.top_role:
        await send_log(
            bot,
            guild,
            "⚠️ Роль карантина недоступна",
            f"Не найдена роль Quarantine или она выше роли бота. Запустите `/setup`.\n"
            f"**Нарушитель:** {member.mention} (`{member.id}`)\n**Причина:** {reason}",
            color=discord.Color.orange(),
        )
        return False

    try:
        roles_to_keep = [r for r in member.roles if r.managed and r != guild.default_role]
        new_roles = list(set(roles_to_keep + [q_role]))
        await member.edit(roles=new_roles, reason=f"[Sentinel Quarantine] {reason}")

        await send_log(
            bot,
            guild,
            "🔒 Пользователь отправлен в карантин",
            f"**Нарушитель:** {member.mention} (`{member.id}`)\n**Причина:** {reason}",
            color=discord.Color.dark_red(),
        )
        return True
    except (discord.Forbidden, discord.HTTPException) as e:
        logger.error(f"[{guild.id}] Ошибка при выдаче карантина {member.id}: {e}")
        return False


# =============================================================================
# UI ДЛЯ НАСТРОЕК (/settings)
# =============================================================================


async def build_settings_embed(bot: "SentinelBot", guild: discord.Guild) -> discord.Embed:
    s = await bot.db.ensure_guild(guild.id)

    def status_icon(val: int) -> str:
        return "🟢 Включено" if val else "🔴 Выключено"

    log_ch = f"<#{s['log_channel_id']}>" if s["log_channel_id"] else "`Не задан`"
    q_role = f"<@&{s['quarantine_role_id']}>" if s["quarantine_role_id"] else "`Не задана`"
    q_ch = f"<#{s['quarantine_channel_id']}>" if s["quarantine_channel_id"] else "`Не задан`"

    embed = discord.Embed(
        title=f"🛡️ Конфигурация защиты — {guild.name}",
        color=discord.Color.blurple(),
    )
    embed.add_field(
        name="Инфраструктура",
        value=(
            f"**Канал логов:** {log_ch}\n"
            f"**Роль карантина:** {q_role}\n"
            f"**Канал карантина:** {q_ch}"
        ),
        inline=False,
    )
    embed.add_field(
        name="Модули безопасности",
        value=(
            f"**Anti-Nuke (Краш-защита):** {status_icon(s['antinuke_enabled'])}\n"
            f"**Anti-Raid (Join Gate):** {status_icon(s['antiraid_enabled'])}\n"
            f"**Anti-Spam (Флуд/Пинги/Инвайты):** {status_icon(s['antispam_enabled'])}\n"
            f"**Фильтр новых аккаунтов (< {s['min_account_days']} дн.):** {status_icon(s['account_age_filter'])}"
        ),
        inline=False,
    )
    embed.add_field(
        name="Пороги Anti-Raid",
        value=f"Триггер Panic Mode: **{s['raid_join_threshold']}** входов за **{s['raid_time_window']}** сек.",
        inline=False,
    )
    return embed


class SettingsToggleView(discord.ui.View):
    def __init__(self, bot: "SentinelBot", guild_id: int, owner_id: int):
        super().__init__(timeout=180)
        self.bot = bot
        self.guild_id = guild_id
        self.owner_id = owner_id

    async def interaction_check(self, interaction: discord.Interaction) -> bool:
        if (
            interaction.user.id != self.owner_id
            and not is_super_admin(interaction.user.id)
            and not interaction.user.guild_permissions.administrator
        ):
            await interaction.response.send_message(
                "❌ Управлять настройками может только владелец или администратор сервера.",
                ephemeral=True,
            )
            return False
        return True

    async def _toggle_field(self, interaction: discord.Interaction, column: str):
        settings = await self.bot.db.ensure_guild(self.guild_id)
        new_val = 0 if settings[column] else 1
        await self.bot.db.update_setting(self.guild_id, column, new_val)
        embed = await build_settings_embed(self.bot, interaction.guild)
        await interaction.response.edit_message(embed=embed, view=self)

    @discord.ui.button(label="Anti-Nuke", style=discord.ButtonStyle.secondary)
    async def toggle_antinuke(self, interaction: discord.Interaction, button: discord.ui.Button):
        await self._toggle_field(interaction, "antinuke_enabled")

    @discord.ui.button(label="Anti-Raid", style=discord.ButtonStyle.secondary)
    async def toggle_antiraid(self, interaction: discord.Interaction, button: discord.ui.Button):
        await self._toggle_field(interaction, "antiraid_enabled")

    @discord.ui.button(label="Anti-Spam", style=discord.ButtonStyle.secondary)
    async def toggle_antispam(self, interaction: discord.Interaction, button: discord.ui.Button):
        await self._toggle_field(interaction, "antispam_enabled")

    @discord.ui.button(label="Фильтр возраста (<7д)", style=discord.ButtonStyle.secondary)
    async def toggle_age_filter(self, interaction: discord.Interaction, button: discord.ui.Button):
        await self._toggle_field(interaction, "account_age_filter")


# =============================================================================
# МОДУЛЬ 1: НАСТРОЙКА И WHITELIST
# =============================================================================


class SetupCog(commands.Cog):
    def __init__(self, bot: "SentinelBot"):
        self.bot = bot

    whitelist_group = app_commands.Group(
        name="whitelist",
        description="Управление белым списком безопасности",
        guild_only=True,
    )

    def _can_manage_security(self, interaction: discord.Interaction) -> bool:
        return (
            has_full_bot_access(interaction.guild, interaction.user)
            or interaction.user.guild_permissions.administrator
        )

    @app_commands.command(
        name="setup",
        description="Автоматическая настройка защиты: канал логов, роль и канал карантина",
    )
    @app_commands.guild_only()
    async def setup_command(self, interaction: discord.Interaction):
        if not self._can_manage_security(interaction):
            await interaction.response.send_message("❌ Требуются права администратора.", ephemeral=True)
            return

        await interaction.response.defer(ephemeral=True)
        guild = interaction.guild
        settings = await self.bot.db.ensure_guild(guild.id)

        try:
            q_role = guild.get_role(settings["quarantine_role_id"]) if settings["quarantine_role_id"] else None
            if not q_role:
                q_role = discord.utils.get(guild.roles, name="Quarantine")
            if not q_role:
                q_role = await guild.create_role(
                    name="Quarantine",
                    permissions=discord.Permissions.none(),
                    color=discord.Color.dark_gray(),
                    reason="[Sentinel Setup] Создание роли карантина",
                )

            category = discord.utils.get(guild.categories, name="🛡️ SECURITY")
            if not category:
                category = await guild.create_category(
                    name="🛡️ SECURITY",
                    reason="[Sentinel Setup] Создание категории безопасности",
                )

            log_channel = guild.get_channel(settings["log_channel_id"]) if settings["log_channel_id"] else None
            if not log_channel:
                log_overwrites = {
                    guild.default_role: discord.PermissionOverwrite(view_channel=False),
                    guild.me: discord.PermissionOverwrite(
                        view_channel=True, send_messages=True, embed_links=True
                    ),
                }
                log_channel = await guild.create_text_channel(
                    name="sentinel-logs",
                    category=category,
                    overwrites=log_overwrites,
                    reason="[Sentinel Setup] Создание канала логов",
                )

            q_channel = guild.get_channel(settings["quarantine_channel_id"]) if settings["quarantine_channel_id"] else None
            if not q_channel:
                q_overwrites = {
                    guild.default_role: discord.PermissionOverwrite(view_channel=False),
                    q_role: discord.PermissionOverwrite(
                        view_channel=True, send_messages=True, read_message_history=True
                    ),
                    guild.me: discord.PermissionOverwrite(view_channel=True, send_messages=True),
                }
                q_channel = await guild.create_text_channel(
                    name="quarantine-zone",
                    category=category,
                    overwrites=q_overwrites,
                    reason="[Sentinel Setup] Создание канала карантина",
                )

            blocked_channels = 0
            for channel in guild.channels:
                if channel.id in (q_channel.id, category.id):
                    continue
                current_overwrite = channel.overwrites_for(q_role)
                if current_overwrite.view_channel is not False:
                    try:
                        await channel.set_permissions(
                            q_role,
                            view_channel=False,
                            send_messages=False,
                            connect=False,
                            reason="[Sentinel Setup] Изоляция роли Quarantine",
                        )
                        blocked_channels += 1
                    except discord.Forbidden:
                        continue

            await self.bot.db.update_setting(guild.id, "log_channel_id", log_channel.id)
            await self.bot.db.update_setting(guild.id, "quarantine_role_id", q_role.id)
            await self.bot.db.update_setting(guild.id, "quarantine_channel_id", q_channel.id)

            await interaction.followup.send(
                f"✅ **Первоначальная настройка завершена!**\n"
                f"• Канал логов: {log_channel.mention}\n"
                f"• Роль карантина: {q_role.mention} (скрыто каналов: `{blocked_channels}`)\n"
                f"• Канал карантина: {q_channel.mention}\n\n"
                f"⚠️ **Важно:** Переместите роль **{guild.me.top_role.name}** в настройках сервера выше ролей модераторов.",
                ephemeral=True,
            )
        except discord.Forbidden:
            await interaction.followup.send(
                "❌ Боту не хватает прав (`Manage Roles` / `Manage Channels`) для завершения настройки.",
                ephemeral=True,
            )

    @app_commands.command(name="set-logs", description="Назначить существующий канал для логов безопасности")
    @app_commands.guild_only()
    async def set_logs(self, interaction: discord.Interaction, channel: discord.TextChannel):
        if not self._can_manage_security(interaction):
            await interaction.response.send_message("❌ Требуются права администратора.", ephemeral=True)
            return

        await self.bot.db.update_setting(interaction.guild.id, "log_channel_id", channel.id)
        await interaction.response.send_message(
            f"✅ Канал логов успешно изменен на {channel.mention}.",
            ephemeral=True,
        )

    @app_commands.command(name="settings", description="Просмотр и управление модулями защиты сервера")
    @app_commands.guild_only()
    async def settings_command(self, interaction: discord.Interaction):
        if not self._can_manage_security(interaction):
            await interaction.response.send_message("❌ Требуются права администратора.", ephemeral=True)
            return

        embed = await build_settings_embed(self.bot, interaction.guild)
        view = SettingsToggleView(self.bot, interaction.guild.id, interaction.guild.owner_id)
        await interaction.response.send_message(embed=embed, view=view, ephemeral=True)

    @whitelist_group.command(name="add", description="Добавить пользователя или роль в белый список")
    async def whitelist_add(
        self,
        interaction: discord.Interaction,
        target: Union[discord.Member, discord.Role],
    ):
        if not has_full_bot_access(interaction.guild, interaction.user):
            await interaction.response.send_message(
                "❌ Изменять Whitelist может только владелец сервера или управляющий ботом.",
                ephemeral=True,
            )
            return

        target_type = "role" if isinstance(target, discord.Role) else "user"
        added = await self.bot.db.add_whitelist(interaction.guild.id, target.id, target_type)
        if added:
            await interaction.response.send_message(
                f"✅ {target.mention} добавлен(а) в белый список защиты.",
                ephemeral=True,
            )
        else:
            await interaction.response.send_message(
                f"ℹ️ {target.mention} уже находится в белом списке.",
                ephemeral=True,
            )

    @whitelist_group.command(name="remove", description="Удалить пользователя или роль из белого списка")
    async def whitelist_remove(
        self,
        interaction: discord.Interaction,
        target: Union[discord.Member, discord.Role],
    ):
        if not has_full_bot_access(interaction.guild, interaction.user):
            await interaction.response.send_message(
                "❌ Изменять Whitelist может только владелец сервера или управляющий ботом.",
                ephemeral=True,
            )
            return

        removed = await self.bot.db.remove_whitelist(interaction.guild.id, target.id)
        if removed:
            await interaction.response.send_message(
                f"🗑️ {target.mention} удален(а) из белого списка.",
                ephemeral=True,
            )
        else:
            await interaction.response.send_message(
                f"ℹ️ {target.mention} не найден(а) в белом списке.",
                ephemeral=True,
            )

    @whitelist_group.command(name="list", description="Показать текущий белый список сервера")
    async def whitelist_list(self, interaction: discord.Interaction):
        if not has_full_bot_access(interaction.guild, interaction.user):
            await interaction.response.send_message(
                "❌ Просматривать Whitelist может только владелец сервера или управляющий ботом.",
                ephemeral=True,
            )
            return

        entries = await self.bot.db.get_whitelist(interaction.guild.id)
        if not entries:
            await interaction.response.send_message(
                "📋 Белый список пуст. Доверенными по умолчанию являются владелец сервера и управляющие ботом.",
                ephemeral=True,
            )
            return

        lines = []
        for item in entries:
            if item["target_type"] == "role":
                lines.append(f"• Роль: <@&{item['target_id']}> (`{item['target_id']}`)")
            else:
                lines.append(f"• Пользователь: <@{item['target_id']}> (`{item['target_id']}`)")

        embed = discord.Embed(
            title=f"📋 Белый список — {interaction.guild.name}",
            description="\n".join(lines),
            color=discord.Color.green(),
        )
        await interaction.response.send_message(embed=embed, ephemeral=True)


# =============================================================================
# МОДУЛЬ 2: ANTI-NUKE (КРАШ-ЗАЩИТА)
# =============================================================================


class AntiNukeCog(commands.Cog):
    def __init__(self, bot: "SentinelBot"):
        self.bot = bot
        self.deletion_tracker: dict[tuple[int, int], deque[float]] = defaultdict(deque)

    def _has_dangerous_perms(self, perms: discord.Permissions) -> list[str]:
        return [perm for perm in DANGEROUS_PERMISSIONS if getattr(perms, perm, False)]

    def _strip_dangerous_perms(self, perms: discord.Permissions) -> discord.Permissions:
        kwargs = {perm: False for perm in DANGEROUS_PERMISSIONS}
        return perms.update(**kwargs)

    async def _fetch_actor(
        self,
        guild: discord.Guild,
        action: discord.AuditLogAction,
        target_id: int,
    ) -> Optional[discord.Member]:
        await asyncio.sleep(0.6)
        try:
            async for entry in guild.audit_logs(limit=5, action=action):
                if entry.target and entry.target.id == target_id:
                    if isinstance(entry.user, discord.Member):
                        return entry.user
                    return guild.get_member(entry.user.id)
        except (discord.Forbidden, discord.HTTPException):
            pass
        return None

    async def _register_deletion(self, guild: discord.Guild, actor: discord.Member, item_desc: str):
        if await is_trusted(self.bot, guild, actor):
            return

        now = time.monotonic()
        key = (guild.id, actor.id)
        history = self.deletion_tracker[key]
        history.append(now)

        while history and now - history[0] > 60.0:
            history.popleft()

        if len(history) > 2:
            history.clear()
            await quarantine_member(
                self.bot,
                guild,
                actor,
                f"Anti-Nuke: превышен лимит удалений (>2 каналов/ролей за 60 сек). Последнее: {item_desc}",
            )

    @commands.Cog.listener()
    async def on_member_join(self, member: discord.Member):
        if not member.bot:
            return

        guild = member.guild
        settings = await self.bot.db.ensure_guild(guild.id)
        if not settings["antinuke_enabled"]:
            return

        actor = await self._fetch_actor(guild, discord.AuditLogAction.bot_add, member.id)
        if await is_trusted(self.bot, guild, actor):
            return

        try:
            await member.ban(reason="[Sentinel Anti-Nuke] Несанкционированное добавление бота")
        except discord.HTTPException:
            pass

        actor_text = f"{actor.mention} (`{actor.id}`)" if actor else "Неизвестно"
        await send_log(
            self.bot,
            guild,
            "🤖 Anti-Nuke: Заблокирован неавторизованный бот",
            f"**Бот:** {member.mention} (`{member.id}`)\n**Кто добавил:** {actor_text}",
            color=discord.Color.red(),
        )

        if actor:
            await quarantine_member(
                self.bot,
                guild,
                actor,
                f"Добавление неавторизованного бота {member} ({member.id})",
            )

    @commands.Cog.listener()
    async def on_guild_role_create(self, role: discord.Role):
        guild = role.guild
        settings = await self.bot.db.ensure_guild(guild.id)
        if not settings["antinuke_enabled"]:
            return

        dangerous = self._has_dangerous_perms(role.permissions)
        if not dangerous:
            return

        actor = await self._fetch_actor(guild, discord.AuditLogAction.role_create, role.id)
        if await is_trusted(self.bot, guild, actor):
            return

        try:
            clean_perms = self._strip_dangerous_perms(role.permissions)
            await role.edit(permissions=clean_perms, reason="[Sentinel Anti-Nuke] Опасные права при создании роли")
        except discord.HTTPException:
            pass

        if actor:
            await quarantine_member(
                self.bot,
                guild,
                actor,
                f"Создание роли `{role.name}` с опасными правами: {', '.join(dangerous)}",
            )

    @commands.Cog.listener()
    async def on_guild_role_update(self, before: discord.Role, after: discord.Role):
        guild = after.guild
        settings = await self.bot.db.ensure_guild(guild.id)
        if not settings["antinuke_enabled"]:
            return

        added_dangerous = [
            perm
            for perm in DANGEROUS_PERMISSIONS
            if not getattr(before.permissions, perm, False) and getattr(after.permissions, perm, False)
        ]
        if not added_dangerous:
            return

        actor = await self._fetch_actor(guild, discord.AuditLogAction.role_update, after.id)
        if await is_trusted(self.bot, guild, actor):
            return

        try:
            clean_perms = self._strip_dangerous_perms(after.permissions)
            await after.edit(permissions=clean_perms, reason="[Sentinel Anti-Nuke] Откат опасных прав роли")
        except discord.HTTPException:
            pass

        if actor:
            await quarantine_member(
                self.bot,
                guild,
                actor,
                f"Выдача опасных прав ({', '.join(added_dangerous)}) роли `{after.name}`",
            )

    @commands.Cog.listener()
    async def on_member_update(self, before: discord.Member, after: discord.Member):
        if before.roles == after.roles:
            return

        guild = after.guild
        settings = await self.bot.db.ensure_guild(guild.id)
        if not settings["antinuke_enabled"]:
            return

        added_roles = [r for r in after.roles if r not in before.roles]
        dangerous_roles = [r for r in added_roles if self._has_dangerous_perms(r.permissions)]
        if not dangerous_roles:
            return

        actor = await self._fetch_actor(guild, discord.AuditLogAction.member_role_update, after.id)
        if await is_trusted(self.bot, guild, actor):
            return

        try:
            await after.remove_roles(*dangerous_roles, reason="[Sentinel Anti-Nuke] Несанкционированная выдача опасной роли")
        except discord.HTTPException:
            pass

        role_names = ", ".join(r.name for r in dangerous_roles)
        if actor:
            await quarantine_member(
                self.bot,
                guild,
                actor,
                f"Несанкционированная выдача роли с опасными правами ({role_names}) участнику {after}",
            )

    @commands.Cog.listener()
    async def on_webhooks_update(self, channel: discord.abc.GuildChannel):
        guild = channel.guild
        settings = await self.bot.db.ensure_guild(guild.id)
        if not settings["antinuke_enabled"]:
            return

        await asyncio.sleep(0.7)
        try:
            webhooks = await channel.webhooks()
        except discord.HTTPException:
            return

        if not webhooks:
            return

        try:
            async for entry in guild.audit_logs(limit=5, action=discord.AuditLogAction.webhook_create):
                wh_id = entry.target.id if entry.target else None
                target_wh = discord.utils.get(webhooks, id=wh_id)
                if not target_wh:
                    continue

                actor = entry.user if isinstance(entry.user, discord.Member) else guild.get_member(entry.user.id)
                if await is_trusted(self.bot, guild, actor):
                    continue

                try:
                    await target_wh.delete(reason="[Sentinel Anti-Nuke] Несанкционированный вебхук")
                except discord.HTTPException:
                    pass

                if actor:
                    await quarantine_member(
                        self.bot,
                        guild,
                        actor,
                        f"Создание вебхука `{target_wh.name}` в канале #{channel.name}",
                    )
        except discord.Forbidden:
            pass

    @commands.Cog.listener()
    async def on_guild_channel_delete(self, channel: discord.abc.GuildChannel):
        guild = channel.guild
        settings = await self.bot.db.ensure_guild(guild.id)
        if not settings["antinuke_enabled"]:
            return

        actor = await self._fetch_actor(guild, discord.AuditLogAction.channel_delete, channel.id)
        if actor:
            await self._register_deletion(guild, actor, f"Канал #{channel.name}")

    @commands.Cog.listener()
    async def on_guild_role_delete(self, role: discord.Role):
        guild = role.guild
        settings = await self.bot.db.ensure_guild(guild.id)
        if not settings["antinuke_enabled"]:
            return

        actor = await self._fetch_actor(guild, discord.AuditLogAction.role_delete, role.id)
        if actor:
            await self._register_deletion(guild, actor, f"Роль @{role.name}")


# =============================================================================
# МОДУЛЬ 3: ANTI-RAID (ЗАЩИТА ОТ РЕЙДОВ)
# =============================================================================


class AntiRaidCog(commands.Cog):
    def __init__(self, bot: "SentinelBot"):
        self.bot = bot
        self.join_history: dict[int, deque[float]] = defaultdict(deque)
        self.panic_until: dict[int, float] = {}

    @commands.Cog.listener()
    async def on_member_join(self, member: discord.Member):
        if member.bot or is_super_admin(member.id):
            return

        guild = member.guild
        settings = await self.bot.db.ensure_guild(guild.id)
        if not settings["antiraid_enabled"]:
            return

        now_mono = time.monotonic()

        if now_mono < self.panic_until.get(guild.id, 0.0):
            if can_bot_act_on(guild, member):
                try:
                    await member.kick(reason="[Sentinel Anti-Raid] Активен Panic Mode")
                except discord.HTTPException:
                    pass
            return

        if settings["account_age_filter"]:
            min_days = settings["min_account_days"]
            account_age = datetime.now(timezone.utc) - member.created_at
            if account_age.days < min_days:
                if can_bot_act_on(guild, member):
                    try:
                        await member.kick(
                            reason=f"[Sentinel Anti-Raid] Возраст аккаунта ({account_age.days} дн.) меньше {min_days} дн."
                        )
                        await send_log(
                            self.bot,
                            guild,
                            "🛡️ Anti-Raid: Кик молодого аккаунта",
                            f"**Пользователь:** {member} (`{member.id}`)\n"
                            f"**Создан:** {account_age.days} дн. назад (минимум: {min_days} дн.)",
                            color=discord.Color.orange(),
                        )
                    except discord.HTTPException:
                        pass
                return

        threshold = settings["raid_join_threshold"]
        window = settings["raid_time_window"]

        joins = self.join_history[guild.id]
        joins.append(now_mono)

        while joins and now_mono - joins[0] > window:
            joins.popleft()

        if len(joins) > threshold:
            self.panic_until[guild.id] = now_mono + 300.0
            joins.clear()

            await send_log(
                self.bot,
                guild,
                "🚨 ТРЕВОГА: Активирован PANIC MODE (Обнаружен рейд)",
                f"Зафиксировано более **{threshold}** входов за **{window}** секунд!\n"
                f"Все новые участники будут автоматически кикаться в течение **5 минут**.",
                color=discord.Color.dark_red(),
            )

            if can_bot_act_on(guild, member):
                try:
                    await member.kick(reason="[Sentinel Anti-Raid] Активация Panic Mode")
                except discord.HTTPException:
                    pass


# =============================================================================
# МОДУЛЬ 4: ANTI-SPAM (ФЛУД, МАСС-ПИНГ, ИНВАЙТЫ)
# =============================================================================


class AntiSpamCog(commands.Cog):
    def __init__(self, bot: "SentinelBot"):
        self.bot = bot
        self.message_history: dict[tuple[int, int], deque[float]] = defaultdict(deque)

    async def _apply_timeout(
        self,
        member: discord.Member,
        duration: timedelta,
        reason: str,
        log_title: str,
        extra_log_info: str = "",
    ) -> None:
        guild = member.guild
        if not can_bot_act_on(guild, member) or member.is_timed_out():
            return

        try:
            await member.timeout(duration, reason=f"[Sentinel Anti-Spam] {reason}")
            description = (
                f"**Нарушитель:** {member.mention} (`{member.id}`)\n"
                f"**Наказание:** Тайм-аут\n"
                f"**Причина:** {reason}"
            )
            if extra_log_info:
                description += f"\n{extra_log_info}"

            await send_log(
                self.bot,
                guild,
                log_title,
                description,
                color=discord.Color.gold(),
            )
        except discord.HTTPException:
            pass

    @commands.Cog.listener()
    async def on_message(self, message: discord.Message):
        if not message.guild or message.author.bot or not isinstance(message.author, discord.Member):
            return

        guild = message.guild
        member = message.author
        settings = await self.bot.db.ensure_guild(guild.id)
        if not settings["antispam_enabled"]:
            return

        if await is_trusted(self.bot, guild, member):
            return

        if INVITE_REGEX.search(message.content):
            try:
                await message.delete()
            except discord.HTTPException:
                pass

            await send_log(
                self.bot,
                guild,
                "🔗 Anti-Spam: Удалена ссылка-приглашение",
                f"**Автор:** {member.mention} (`{member.id}`)\n**Канал:** {message.channel.mention}",
                color=discord.Color.orange(),
            )
            return

        total_mentions = len(message.mentions) + len(message.role_mentions)
        if total_mentions > 5:
            try:
                await message.delete()
            except discord.HTTPException:
                pass

            await self._apply_timeout(
                member,
                timedelta(hours=1),
                f"Массовый пинг ({total_mentions} упоминаний в одном сообщении)",
                "📢 Anti-Spam: Массовый пинг (Мут 1 час)",
            )
            return

        now = time.monotonic()
        key = (guild.id, member.id)
        timestamps = self.message_history[key]
        timestamps.append(now)

        while timestamps and now - timestamps[0] > 4.0:
            timestamps.popleft()

        if len(timestamps) > 5:
            timestamps.clear()

            deleted_count = 0
            if isinstance(message.channel, discord.TextChannel):
                try:
                    cutoff = datetime.now(timezone.utc) - timedelta(seconds=30)
                    deleted = await message.channel.purge(
                        limit=50,
                        check=lambda m: m.author.id == member.id,
                        after=cutoff,
                        reason="[Sentinel Anti-Spam] Очистка флуда",
                    )
                    deleted_count = len(deleted)
                except (discord.Forbidden, discord.HTTPException):
                    pass

            await self._apply_timeout(
                member,
                timedelta(minutes=10),
                "Флуд сообщениями (>5 сообщений за 4 секунды)",
                "💬 Anti-Spam: Флуд (Мут 10 минут)",
                extra_log_info=f"**Канал:** {message.channel.mention}\n**Удалено сообщений:** `{deleted_count}`",
            )


# =============================================================================
# МОДУЛЬ 5: РУЧНАЯ МОДЕРАЦИЯ
# =============================================================================


class ModerationCog(commands.Cog):
    def __init__(self, bot: "SentinelBot"):
        self.bot = bot

    def _has_mod_perm(self, interaction: discord.Interaction, perm_name: str) -> bool:
        if has_full_bot_access(interaction.guild, interaction.user):
            return True
        return bool(getattr(interaction.user.guild_permissions, perm_name, False))

    def _check_hierarchy(self, interaction: discord.Interaction, target: discord.Member) -> Optional[str]:
        guild = interaction.guild
        moderator = interaction.user

        if target.id == moderator.id:
            return "❌ Вы не можете применить это действие к самому себе."
        if target.id == guild.me.id:
            return "❌ Я не могу применить это действие к самому себе."
        if target.id == guild.owner_id:
            return "❌ Нельзя применить это действие к владельцу сервера."
        if is_super_admin(target.id):
            return "❌ Нельзя применить это действие к управляющему ботом."

        if isinstance(moderator, discord.Member) and not has_full_bot_access(guild, moderator):
            if moderator.top_role <= target.top_role:
                return "❌ Ваша высшая роль ниже или равна роли указанного пользователя."

        if not can_bot_act_on(guild, target):
            return "❌ Моя высшая роль ниже или равна роли указанного пользователя."

        return None

    async def _notify_dm(
        self,
        user: discord.abc.User,
        guild_name: str,
        title: str,
        reason: str,
        extra: Optional[str] = None,
    ) -> bool:
        embed = discord.Embed(
            title=title,
            description=f"**Сервер:** {guild_name}\n**Причина:** {reason}",
            color=discord.Color.orange(),
            timestamp=datetime.now(timezone.utc),
        )
        if extra:
            embed.add_field(name="Детали", value=extra, inline=False)
        try:
            await user.send(embed=embed)
            return True
        except (discord.Forbidden, discord.HTTPException):
            return False

    @app_commands.command(name="warn", description="Выдать предупреждение пользователю")
    @app_commands.describe(member="Нарушитель", reason="Причина предупреждения")
    @app_commands.guild_only()
    async def warn_command(
        self,
        interaction: discord.Interaction,
        member: discord.Member,
        reason: str = "Нарушение правил сервера",
    ):
        if not self._has_mod_perm(interaction, "moderate_members"):
            await interaction.response.send_message("❌ Недостаточно прав.", ephemeral=True)
            return
        if member.bot:
            await interaction.response.send_message("❌ Нельзя выдать предупреждение боту.", ephemeral=True)
            return

        error = self._check_hierarchy(interaction, member)
        if error:
            await interaction.response.send_message(error, ephemeral=True)
            return

        await interaction.response.defer(ephemeral=True)
        guild = interaction.guild

        warn_count = await self.bot.db.add_warn(guild.id, member.id, interaction.user.id, reason)
        dm_sent = await self._notify_dm(
            member,
            guild.name,
            f"⚠️ Вы получили предупреждение (#{warn_count})",
            reason,
            extra=f"Всего активных предупреждений: **{warn_count}/5**",
        )

        auto_action_text = "Нет"
        if warn_count == 3:
            try:
                await member.timeout(timedelta(hours=1), reason="[Sentinel Auto-Mod] 3 предупреждения")
                auto_action_text = "Авто-мут на 1 час (3-й варн)"
            except discord.HTTPException:
                auto_action_text = "Ошибка выдачи авто-мута (3-й варн)"
        elif warn_count >= 5:
            try:
                await self._notify_dm(member, guild.name, "🔨 Автоматический бан", "Достигнут лимит в 5 предупреждений.")
                await member.ban(reason="[Sentinel Auto-Mod] 5 предупреждений", delete_message_days=0)
                auto_action_text = "Авто-бан (5-й варн)"
            except discord.HTTPException:
                auto_action_text = "Ошибка выдачи авто-бана (5-й варн)"

        await send_log(
            self.bot,
            guild,
            f"⚠️ Выдано предупреждение (#{warn_count})",
            f"**Нарушитель:** {member.mention} (`{member.id}`)\n"
            f"**Модератор:** {interaction.user.mention} (`{interaction.user.id}`)\n"
            f"**Причина:** {reason}\n"
            f"**Авто-санкция:** {auto_action_text}\n"
            f"**ЛС доставлено:** {'Да' if dm_sent else 'Нет'}",
            color=discord.Color.gold(),
        )

        await interaction.followup.send(
            f"✅ Пользователю {member.mention} выдано предупреждение **#{warn_count}**.\n"
            f"**Причина:** {reason}\n**Авто-санкция:** {auto_action_text}",
            ephemeral=True,
        )

    @app_commands.command(name="warns", description="Посмотреть активные предупреждения пользователя")
    @app_commands.describe(member="Пользователь")
    @app_commands.guild_only()
    async def warns_command(self, interaction: discord.Interaction, member: discord.Member):
        if not self._has_mod_perm(interaction, "moderate_members"):
            await interaction.response.send_message("❌ Недостаточно прав.", ephemeral=True)
            return

        warns = await self.bot.db.get_warns(interaction.guild.id, member.id)
        if not warns:
            await interaction.response.send_message(
                f"📋 У пользователя {member.mention} нет активных предупреждений.",
                ephemeral=True,
            )
            return

        embed = discord.Embed(
            title=f"📋 Предупреждения — {member} ({len(warns)})",
            color=discord.Color.gold(),
            timestamp=datetime.now(timezone.utc),
        )
        for idx, w in enumerate(warns, start=1):
            embed.add_field(
                name=f"#{idx} • {w['created_at']}",
                value=f"**Причина:** {w['reason']}\n**Модератор:** <@{w['moderator_id']}> (`{w['moderator_id']}`)",
                inline=False,
            )
        await interaction.response.send_message(embed=embed, ephemeral=True)

    @app_commands.command(name="unwarn", description="Снять конкретное предупреждение по номеру")
    @app_commands.describe(member="Пользователь", warn_number="Номер предупреждения из /warns")
    @app_commands.guild_only()
    async def unwarn_command(
        self,
        interaction: discord.Interaction,
        member: discord.Member,
        warn_number: app_commands.Range[int, 1, 100],
    ):
        if not self._has_mod_perm(interaction, "moderate_members"):
            await interaction.response.send_message("❌ Недостаточно прав.", ephemeral=True)
            return

        warns = await self.bot.db.get_warns(interaction.guild.id, member.id)
        if not warns or warn_number > len(warns):
            await interaction.response.send_message(
                f"❌ Предупреждение **#{warn_number}** у {member.mention} не найдено.",
                ephemeral=True,
            )
            return

        target_warn = warns[warn_number - 1]
        await self.bot.db.remove_warn_by_id(interaction.guild.id, target_warn["id"])

        await send_log(
            self.bot,
            interaction.guild,
            "🗑️ Снято предупреждение",
            f"**Пользователь:** {member.mention} (`{member.id}`)\n"
            f"**Модератор:** {interaction.user.mention}\n"
            f"**Удаленный варн (#{warn_number}):** {target_warn['reason']}",
            color=discord.Color.green(),
        )
        await interaction.response.send_message(
            f"✅ Предупреждение **#{warn_number}** снято с {member.mention}.",
            ephemeral=True,
        )

    @app_commands.command(name="clearwarns", description="Полностью очистить предупреждения пользователя")
    @app_commands.describe(member="Пользователь")
    @app_commands.guild_only()
    async def clearwarns_command(self, interaction: discord.Interaction, member: discord.Member):
        if not self._has_mod_perm(interaction, "administrator"):
            await interaction.response.send_message("❌ Требуются права администратора.", ephemeral=True)
            return

        deleted_count = await self.bot.db.clear_warns(interaction.guild.id, member.id)
        if deleted_count == 0:
            await interaction.response.send_message(f"ℹ️ У {member.mention} нет предупреждений.", ephemeral=True)
            return

        await send_log(
            self.bot,
            interaction.guild,
            "🧹 Очищена история предупреждений",
            f"**Пользователь:** {member.mention} (`{member.id}`)\n"
            f"**Модератор:** {interaction.user.mention}\n**Удалено:** {deleted_count}",
            color=discord.Color.green(),
        )
        await interaction.response.send_message(
            f"✅ Удалено **{deleted_count}** предупреждений у {member.mention}.",
            ephemeral=True,
        )

    @app_commands.command(name="ban", description="Забанить пользователя на сервере")
    @app_commands.describe(member="Пользователь", reason="Причина", delete_days="Удалить сообщения за N дней (0-7)")
    @app_commands.guild_only()
    async def ban_command(
        self,
        interaction: discord.Interaction,
        member: discord.Member,
        reason: str = "Не указана",
        delete_days: app_commands.Range[int, 0, 7] = 0,
    ):
        if not self._has_mod_perm(interaction, "ban_members"):
            await interaction.response.send_message("❌ Недостаточно прав.", ephemeral=True)
            return

        error = self._check_hierarchy(interaction, member)
        if error:
            await interaction.response.send_message(error, ephemeral=True)
            return

        await interaction.response.defer(ephemeral=True)
        dm_sent = await self._notify_dm(member, interaction.guild.name, "🔨 Вы были забанены на сервере", reason)

        try:
            await member.ban(reason=f"[{interaction.user}] {reason}", delete_message_seconds=delete_days * 86400)
        except (discord.Forbidden, discord.HTTPException) as e:
            await interaction.followup.send(f"❌ Не удалось забанить пользователя: {e}", ephemeral=True)
            return

        await send_log(
            self.bot,
            interaction.guild,
            "🔨 Бан пользователя",
            f"**Нарушитель:** {member} (`{member.id}`)\n**Модератор:** {interaction.user.mention}\n"
            f"**Причина:** {reason}\n**ЛС доставлено:** {'Да' if dm_sent else 'Нет'}",
            color=discord.Color.dark_red(),
        )
        await interaction.followup.send(f"✅ Пользователь **{member}** забанен. Причина: {reason}", ephemeral=True)

    @app_commands.command(name="unban", description="Разбанить пользователя по Discord ID")
    @app_commands.describe(user_id="Числовой ID пользователя", reason="Причина")
    @app_commands.guild_only()
    async def unban_command(self, interaction: discord.Interaction, user_id: str, reason: str = "Не указана"):
        if not self._has_mod_perm(interaction, "ban_members"):
            await interaction.response.send_message("❌ Недостаточно прав.", ephemeral=True)
            return

        if not user_id.isdigit():
            await interaction.response.send_message("❌ Укажите корректный числовой ID.", ephemeral=True)
            return

        await interaction.response.defer(ephemeral=True)
        try:
            user = await self.bot.fetch_user(int(user_id))
            await interaction.guild.unban(user, reason=f"[{interaction.user}] {reason}")
        except (discord.NotFound, discord.Forbidden, discord.HTTPException) as e:
            await interaction.followup.send(f"❌ Ошибка разбана: {e}", ephemeral=True)
            return

        await send_log(
            self.bot,
            interaction.guild,
            "🔓 Разбан пользователя",
            f"**Пользователь:** {user} (`{user.id}`)\n**Модератор:** {interaction.user.mention}\n**Причина:** {reason}",
            color=discord.Color.green(),
        )
        await interaction.followup.send(f"✅ Пользователь **{user}** разбанен.", ephemeral=True)

    @app_commands.command(name="kick", description="Выгнать пользователя с сервера")
    @app_commands.describe(member="Пользователь", reason="Причина")
    @app_commands.guild_only()
    async def kick_command(self, interaction: discord.Interaction, member: discord.Member, reason: str = "Не указана"):
        if not self._has_mod_perm(interaction, "kick_members"):
            await interaction.response.send_message("❌ Недостаточно прав.", ephemeral=True)
            return

        error = self._check_hierarchy(interaction, member)
        if error:
            await interaction.response.send_message(error, ephemeral=True)
            return

        await interaction.response.defer(ephemeral=True)
        dm_sent = await self._notify_dm(member, interaction.guild.name, "👢 Вы были кикнуты с сервера", reason)

        try:
            await member.kick(reason=f"[{interaction.user}] {reason}")
        except (discord.Forbidden, discord.HTTPException) as e:
            await interaction.followup.send(f"❌ Не удалось кикнуть пользователя: {e}", ephemeral=True)
            return

        await send_log(
            self.bot,
            interaction.guild,
            "👢 Кик пользователя",
            f"**Нарушитель:** {member} (`{member.id}`)\n**Модератор:** {interaction.user.mention}\n"
            f"**Причина:** {reason}\n**ЛС доставлено:** {'Да' if dm_sent else 'Нет'}",
            color=discord.Color.orange(),
        )
        await interaction.followup.send(f"✅ Пользователь **{member}** кикнут. Причина: {reason}", ephemeral=True)

    @app_commands.command(name="mute", description="Выдать тайм-аут пользователю")
    @app_commands.describe(member="Пользователь", duration="Длительность (10m, 1h, 1d — макс 28d)", reason="Причина")
    @app_commands.guild_only()
    async def mute_command(
        self,
        interaction: discord.Interaction,
        member: discord.Member,
        duration: str,
        reason: str = "Не указана",
    ):
        if not self._has_mod_perm(interaction, "moderate_members"):
            await interaction.response.send_message("❌ Недостаточно прав.", ephemeral=True)
            return

        error = self._check_hierarchy(interaction, member)
        if error:
            await interaction.response.send_message(error, ephemeral=True)
            return

        delta = parse_duration(duration)
        if delta is None:
            await interaction.response.send_message(
                "❌ Неверный формат времени. Примеры: `30s`, `10m`, `2h`, `1d`, `1w` (максимум `28d`).",
                ephemeral=True,
            )
            return

        try:
            await member.timeout(delta, reason=f"[{interaction.user}] {reason}")
        except (discord.Forbidden, discord.HTTPException) as e:
            await interaction.response.send_message(f"❌ Ошибка выдачи тайм-аута: {e}", ephemeral=True)
            return

        await self._notify_dm(member, interaction.guild.name, f"🔇 Вам выдан тайм-аут на {duration}", reason)
        await send_log(
            self.bot,
            interaction.guild,
            "🔇 Выдан тайм-аут (Мут)",
            f"**Нарушитель:** {member.mention} (`{member.id}`)\n**Модератор:** {interaction.user.mention}\n"
            f"**Длительность:** `{duration}`\n**Причина:** {reason}",
            color=discord.Color.gold(),
        )
        await interaction.response.send_message(
            f"✅ Пользователю {member.mention} выдан тайм-аут на **{duration}**.",
            ephemeral=True,
        )

    @app_commands.command(name="unmute", description="Снять тайм-аут с пользователя")
    @app_commands.describe(member="Пользователь")
    @app_commands.guild_only()
    async def unmute_command(self, interaction: discord.Interaction, member: discord.Member):
        if not self._has_mod_perm(interaction, "moderate_members"):
            await interaction.response.send_message("❌ Недостаточно прав.", ephemeral=True)
            return

        error = self._check_hierarchy(interaction, member)
        if error:
            await interaction.response.send_message(error, ephemeral=True)
            return

        if not member.is_timed_out():
            await interaction.response.send_message(f"ℹ️ У {member.mention} нет активного тайм-аута.", ephemeral=True)
            return

        try:
            await member.timeout(None, reason=f"[{interaction.user}] Снятие мута")
        except discord.HTTPException as e:
            await interaction.response.send_message(f"❌ Ошибка: {e}", ephemeral=True)
            return

        await send_log(
            self.bot,
            interaction.guild,
            "🔊 Снят тайм-аут",
            f"**Пользователь:** {member.mention} (`{member.id}`)\n**Модератор:** {interaction.user.mention}",
            color=discord.Color.green(),
        )
        await interaction.response.send_message(f"✅ Тайм-аут с {member.mention} снят.", ephemeral=True)

    @app_commands.command(name="clear", description="Очистить сообщения в текущем канале")
    @app_commands.describe(amount="Количество (1-100)", member="Опционально: только от этого пользователя")
    @app_commands.guild_only()
    async def clear_command(
        self,
        interaction: discord.Interaction,
        amount: app_commands.Range[int, 1, 100],
        member: Optional[discord.Member] = None,
    ):
        if not self._has_mod_perm(interaction, "manage_messages"):
            await interaction.response.send_message("❌ Недостаточно прав.", ephemeral=True)
            return

        channel = interaction.channel
        if not isinstance(channel, discord.TextChannel):
            await interaction.response.send_message("❌ Работает только в текстовых каналах.", ephemeral=True)
            return

        await interaction.response.defer(ephemeral=True)
        check_fn = (lambda m: m.author.id == member.id) if member else (lambda m: True)

        try:
            deleted = await channel.purge(limit=amount, check=check_fn, reason=f"[{interaction.user}] Очистка")
        except (discord.Forbidden, discord.HTTPException) as e:
            await interaction.followup.send(f"❌ Ошибка очистки: {e}", ephemeral=True)
            return

        filter_text = f" от {member.mention}" if member else ""
        await send_log(
            self.bot,
            interaction.guild,
            "🧹 Очистка сообщений",
            f"**Канал:** {channel.mention}\n**Модератор:** {interaction.user.mention}\n"
            f"**Удалено:** `{len(deleted)}`{filter_text}",
            color=discord.Color.blurple(),
        )
        await interaction.followup.send(f"✅ Удалено **{len(deleted)}** сообщений{filter_text}.", ephemeral=True)

    @app_commands.command(name="lock", description="Закрыть текущий канал для @everyone")
    @app_commands.describe(reason="Причина блокировки")
    @app_commands.guild_only()
    async def lock_command(self, interaction: discord.Interaction, reason: str = "Блокировка канала модератором"):
        if not self._has_mod_perm(interaction, "manage_channels"):
            await interaction.response.send_message("❌ Недостаточно прав.", ephemeral=True)
            return

        channel = interaction.channel
        if not isinstance(channel, discord.TextChannel):
            await interaction.response.send_message("❌ Работает только в текстовых каналах.", ephemeral=True)
            return

        overwrite = channel.overwrites_for(interaction.guild.default_role)
        overwrite.send_messages = False
        try:
            await channel.set_permissions(interaction.guild.default_role, overwrite=overwrite, reason=reason)
        except discord.Forbidden:
            await interaction.response.send_message("❌ Нет прав `Manage Channels`.", ephemeral=True)
            return

        await send_log(
            self.bot,
            interaction.guild,
            "🔒 Канал заблокирован",
            f"**Канал:** {channel.mention}\n**Модератор:** {interaction.user.mention}\n**Причина:** {reason}",
            color=discord.Color.red(),
        )
        await interaction.response.send_message(f"🔒 Канал {channel.mention} закрыт.")

    @app_commands.command(name="unlock", description="Открыть текущий канал для @everyone")
    @app_commands.guild_only()
    async def unlock_command(self, interaction: discord.Interaction):
        if not self._has_mod_perm(interaction, "manage_channels"):
            await interaction.response.send_message("❌ Недостаточно прав.", ephemeral=True)
            return

        channel = interaction.channel
        if not isinstance(channel, discord.TextChannel):
            await interaction.response.send_message("❌ Работает только в текстовых каналах.", ephemeral=True)
            return

        overwrite = channel.overwrites_for(interaction.guild.default_role)
        overwrite.send_messages = None
        try:
            await channel.set_permissions(interaction.guild.default_role, overwrite=overwrite)
        except discord.Forbidden:
            await interaction.response.send_message("❌ Нет прав `Manage Channels`.", ephemeral=True)
            return

        await send_log(
            self.bot,
            interaction.guild,
            "🔓 Канал разблокирован",
            f"**Канал:** {channel.mention}\n**Модератор:** {interaction.user.mention}",
            color=discord.Color.green(),
        )
        await interaction.response.send_message(f"🔓 Канал {channel.mention} открыт.")

    @app_commands.command(name="slowmode", description="Установить медленный режим в канале")
    @app_commands.describe(seconds="Задержка в секундах (0 — выключить)")
    @app_commands.guild_only()
    async def slowmode_command(self, interaction: discord.Interaction, seconds: app_commands.Range[int, 0, 21600]):
        if not self._has_mod_perm(interaction, "manage_channels"):
            await interaction.response.send_message("❌ Недостаточно прав.", ephemeral=True)
            return

        channel = interaction.channel
        if not isinstance(channel, discord.TextChannel):
            await interaction.response.send_message("❌ Работает только в текстовых каналах.", ephemeral=True)
            return

        try:
            await channel.edit(slowmode_delay=seconds)
        except discord.Forbidden:
            await interaction.response.send_message("❌ Нет прав `Manage Channels`.", ephemeral=True)
            return

        status = f"**{seconds} сек.**" if seconds > 0 else "**выключен**"
        await send_log(
            self.bot,
            interaction.guild,
            "⏱️ Изменен медленный режим",
            f"**Канал:** {channel.mention}\n**Модератор:** {interaction.user.mention}\n**Режим:** {status}",
            color=discord.Color.blurple(),
        )
        await interaction.response.send_message(f"✅ Медленный режим: {status}.", ephemeral=True)

    @app_commands.command(name="quarantine", description="Вручную отправить пользователя в карантин")
    @app_commands.describe(member="Пользователь", reason="Причина")
    @app_commands.guild_only()
    async def quarantine_command(
        self,
        interaction: discord.Interaction,
        member: discord.Member,
        reason: str = "Ручная изоляция модератором",
    ):
        if not self._has_mod_perm(interaction, "manage_roles"):
            await interaction.response.send_message("❌ Недостаточно прав.", ephemeral=True)
            return

        error = self._check_hierarchy(interaction, member)
        if error:
            await interaction.response.send_message(error, ephemeral=True)
            return

        await interaction.response.defer(ephemeral=True)
        success = await quarantine_member(self.bot, interaction.guild, member, f"Модератор {interaction.user}: {reason}")
        if success:
            await interaction.followup.send(f"🔒 {member.mention} отправлен в карантин.", ephemeral=True)
        else:
            await interaction.followup.send("❌ Ошибка карантина. Проверьте `/setup` и иерархию ролей.", ephemeral=True)

    @app_commands.command(name="unquarantine", description="Выпустить пользователя из карантина")
    @app_commands.describe(member="Пользователь")
    @app_commands.guild_only()
    async def unquarantine_command(self, interaction: discord.Interaction, member: discord.Member):
        if not self._has_mod_perm(interaction, "manage_roles"):
            await interaction.response.send_message("❌ Недостаточно прав.", ephemeral=True)
            return

        error = self._check_hierarchy(interaction, member)
        if error:
            await interaction.response.send_message(error, ephemeral=True)
            return

        settings = await self.bot.db.ensure_guild(interaction.guild.id)
        q_role_id = settings.get("quarantine_role_id")
        q_role = interaction.guild.get_role(q_role_id) if q_role_id else None

        if not q_role or q_role not in member.roles:
            await interaction.response.send_message(f"ℹ️ {member.mention} не в карантине.", ephemeral=True)
            return

        try:
            await member.remove_roles(q_role, reason=f"[{interaction.user}] Вывод из карантина")
        except discord.Forbidden:
            await interaction.response.send_message("❌ Недостаточно прав.", ephemeral=True)
            return

        await send_log(
            self.bot,
            interaction.guild,
            "🔓 Пользователь выпущен из карантина",
            f"**Пользователь:** {member.mention} (`{member.id}`)\n**Модератор:** {interaction.user.mention}",
            color=discord.Color.green(),
        )
        await interaction.response.send_message(f"✅ Роль карантина снята с {member.mention}.", ephemeral=True)


# =============================================================================
# ТОЧКА ВХОДА БОТА
# =============================================================================


class SentinelBot(commands.Bot):
    def __init__(self):
        intents = discord.Intents.default()
        intents.members = True
        intents.message_content = True
        intents.moderation = True
        intents.guilds = True

        super().__init__(
            command_prefix=commands.when_mentioned,
            intents=intents,
            help_command=None,
        )
        self.db = Database("sentinel.db")

    async def setup_hook(self) -> None:
        await self.db.connect()
        logger.info("База данных SQLite инициализирована.")

        await self.add_cog(SetupCog(self))
        await self.add_cog(AntiNukeCog(self))
        await self.add_cog(AntiRaidCog(self))
        await self.add_cog(AntiSpamCog(self))
        await self.add_cog(ModerationCog(self))
        logger.info("Все модули защиты и модерации загружены.")

        synced = await self.tree.sync()
        logger.info(f"Синхронизировано {len(synced)} Slash-команд.")

    async def on_ready(self) -> None:
        logger.info(f"Бот авторизован как {self.user} (ID: {self.user.id})")
        logger.info(f"Активен на {len(self.guilds)} серверах.")
        await self.change_presence(
            activity=discord.Activity(
                type=discord.ActivityType.watching,
                name="за безопасностью серверов",
            )
        )

    async def close(self) -> None:
        logger.info("Завершение работы бота...")
        await self.db.close()
        await super().close()


async def main() -> None:
    token = os.getenv("DISCORD_TOKEN")
    if not token:
        logger.critical("Переменная окружения DISCORD_TOKEN не найдена!")
        sys.exit(1)

    bot = SentinelBot()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, lambda: asyncio.create_task(bot.close()))
        except NotImplementedError:
            pass

    async with bot:
        await bot.start(token)


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
