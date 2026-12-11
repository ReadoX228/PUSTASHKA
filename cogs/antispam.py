import logging
import re
import time
from collections import defaultdict, deque
from datetime import timedelta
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
        self.message_history: dict[tuple[int, int], deque[float]] = defaultdict(deque)

    async def _apply_timeout(
        self,
        member: discord.Member,
        duration: timedelta,
        reason: str,
        log_title: str,
    ) -> None:
        guild = member.guild
        if not can_bot_act_on(guild, member):
            return

        if member.is_timed_out():
            return

        try:
            await member.timeout(duration, reason=f"[Sentinel Anti-Spam] {reason}")
            await send_log(
                self.bot,
                guild,
                log_title,
                f"**Нарушитель:** {member.mention} (`{member.id}`)\n**Наказание:** Тайм-аут\n**Причина:** {reason}",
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

        if await is_trusted(self.bot, guild, member):
            return

        # 1. БЛОКИРОВКА ССЫЛОК-ПРИГЛАШЕНИЙ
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

        # 2. АНТИ-ПИНГ (> 5 упоминаний в одном сообщении)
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

        # 3. АНТИ-ФЛУД (> 5 сообщений за 4 секунды -> мут на 10 минут)
        now = time.monotonic()
        key = (guild.id, member.id)
        timestamps = self.message_history[key]
        timestamps.append(now)

        while timestamps and now - timestamps[0] > 4.0:
            timestamps.popleft()

        if len(timestamps) > 5:
            timestamps.clear()
            await self._apply_timeout(
                member,
                timedelta(minutes=10),
                "Флуд сообщениями (>5 сообщений за 4 секунды)",
                "💬 Anti-Spam: Флуд (Мут 10 минут)",
            )


async def setup(bot):
    await bot.add_cog(AntiSpamCog(bot))
