import logging
import time
from collections import defaultdict, deque
from datetime import datetime, timezone
import discord
from discord.ext import commands
from utils.helpers import can_bot_act_on, send_log

logger = logging.getLogger("SentinelBot.AntiRaid")


class AntiRaidCog(commands.Cog):
    def __init__(self, bot):
        self.bot = bot
        self.join_history: dict[int, deque[float]] = defaultdict(deque)
        self.panic_until: dict[int, float] = {}

    @commands.Cog.listener()
    async def on_member_join(self, member: discord.Member):
        if member.bot:
            return

        guild = member.guild
        settings = await self.bot.db.ensure_guild(guild.id)
        if not settings["antiraid_enabled"]:
            return

        now_mono = time.monotonic()

        # 1. Проверка активного Panic Mode
        if now_mono < self.panic_until.get(guild.id, 0.0):
            if can_bot_act_on(guild, member):
                try:
                    await member.kick(reason="[Sentinel Anti-Raid] Активен Panic Mode (защита от рейда)")
                except discord.HTTPException:
                    pass
            return

        # 2. Фильтр возраста аккаунта (< 7 дней по умолчанию)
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

        # 3. Отслеживание скорости входа (> 7 аккаунтов за 15 секунд -> Panic Mode на 5 минут)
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


async def setup(bot):
    await bot.add_cog(AntiRaidCog(bot))
