import logging
import re
import time
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
import discord
from discord.ext import commands
from utils.helpers import can_bot_act_on, is_trusted, send_log

logger = logging.getLogger("SentinelBot.AntiSpam")

INVITE_REGEX = re.compile(
    r"(?:https?://)?(?:www\.)?(?:discord\.(?:gg|io|me|li)|discordapp\.com/invite|discord\.com/invite)/[a-zA-Z0-9\-]+",
    re.IGNORECASE,
)


class AntiSpamCog(commands.Cog):
    def __init__(self, bot):
        self.bot = bot
        # {(guild_id, user_id): deque([timestamps])}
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
        if not can_bot_act_on(guild, member):
            return

        if member.is_timed_out():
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
        except discord.HTTPException as e:
            logger.warning(f"[{guild.id}] Не удалось выдать timeout {member.id}: {e}")

    @commands.Cog.listener()
    async def on_message(self, message: discord.Message):
        if not message.guild or message.author.bot:
            return

        if not isinstance(message.author, discord.Member):
            return

        guild = message.guild
        member = message.author
        settings = await self.bot.db.ensure_guild(guild.id)
        if not settings["antispam_enabled"]:
            return

        # Игнорируем владельца и Whitelist
        if await is_trusted(self.bot, guild, member):
            return

        # 1. БЛОКИРОВКА ССЫЛОК-ПРИГЛАШЕНИЙ НА СТОРОННИЕ СЕРВЕРЫ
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

        # 2. АНТИ-ПИНГ (> 5 упоминаний пользователей или ролей в одном сообщении)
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

        # 3. АНТИ-ФЛУД (> 5 сообщений за 4 секунды -> мут на 10 минут + очистка флуда)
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
                    cutoff = datetime.now(timezone.utc) - timedelta(seconds=10)
                    deleted = await message.channel.purge(
                        limit=15,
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


async def setup(bot):
    await bot.add_cog(AntiSpamCog(bot))
