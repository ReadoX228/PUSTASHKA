import asyncio
import logging
import time
from collections import defaultdict, deque
import discord
from discord.ext import commands
from utils.helpers import is_trusted, quarantine_member, send_log

logger = logging.getLogger("SentinelBot.AntiNuke")

DANGEROUS_PERMISSIONS = (
    "administrator",
    "ban_members",
    "kick_members",
    "manage_channels",
    "manage_roles",
    "manage_webhooks",
)


class AntiNukeCog(commands.Cog):
    def __init__(self, bot):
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
    ) -> discord.Member | None:
        await asyncio.sleep(0.6)
        try:
            async for entry in guild.audit_logs(limit=5, action=action):
                if entry.target and entry.target.id == target_id:
                    if isinstance(entry.user, discord.Member):
                        return entry.user
                    return guild.get_member(entry.user.id)
        except discord.Forbidden:
            logger.warning(f"[{guild.id}] Нет прав View Audit Log.")
        except discord.HTTPException:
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
        except discord.HTTPException as e:
            logger.error(f"[{guild.id}] Не удалось забанить бота {member.id}: {e}")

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


async def setup(bot):
    await bot.add_cog(AntiNukeCog(bot))
