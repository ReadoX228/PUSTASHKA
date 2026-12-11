import logging
import re
from datetime import datetime, timedelta, timezone
from typing import Optional
import discord
from discord import app_commands
from discord.ext import commands
from utils.helpers import can_bot_act_on, quarantine_member, send_log

logger = logging.getLogger("SentinelBot.Moderation")

DURATION_REGEX = re.compile(r"^(\d+)\s*([smhdw])$", re.IGNORECASE)
MAX_TIMEOUT_SECONDS = 28 * 24 * 3600


def parse_duration(duration_str: str) -> Optional[timedelta]:
    """Парсит строку формата '10m', '1h', '2d', '30s', '1w' в timedelta."""
    match = DURATION_REGEX.match(duration_str.strip())
    if not match:
        return None

    value = int(match.group(1))
    unit = match.group(2).lower()
    if value <= 0:
        return None

    multipliers = {
        "s": 1,
        "m": 60,
        "h": 3600,
        "d": 86400,
        "w": 604800,
    }
    total_seconds = value * multipliers[unit]
    if total_seconds > MAX_TIMEOUT_SECONDS:
        return None

    return timedelta(seconds=total_seconds)


class ModerationCog(commands.Cog):
    def __init__(self, bot):
        self.bot = bot

    def _check_hierarchy(
        self,
        interaction: discord.Interaction,
        target: discord.Member,
    ) -> Optional[str]:
        guild = interaction.guild
        moderator = interaction.user

        if target.id == moderator.id:
            return "❌ Вы не можете применить это действие к самому себе."
        if target.id == guild.me.id:
            return "❌ Я не могу применить это действие к самому себе."
        if target.id == guild.owner_id:
            return "❌ Нельзя применить это действие к владельцу сервера."

        if isinstance(moderator, discord.Member) and moderator.id != guild.owner_id:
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

    # --- WARNS ---

    @app_commands.command(name="warn", description="Выдать предупреждение пользователю")
    @app_commands.describe(member="Нарушитель", reason="Причина предупреждения")
    @app_commands.guild_only()
    @app_commands.default_permissions(moderate_members=True)
    async def warn_command(
        self,
        interaction: discord.Interaction,
        member: discord.Member,
        reason: str = "Нарушение правил сервера",
    ):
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
                await member.timeout(
                    timedelta(hours=1),
                    reason="[Sentinel Auto-Mod] Достигнуто 3 предупреждения",
                )
                auto_action_text = "Авто-мут на 1 час (3-й варн)"
            except discord.HTTPException:
                auto_action_text = "Ошибка выдачи авто-мута (3-й варн)"
        elif warn_count >= 5:
            try:
                await self._notify_dm(
                    member,
                    guild.name,
                    "🔨 Автоматический бан",
                    "Достигнут лимит в 5 предупреждений.",
                )
                await member.ban(
                    reason="[Sentinel Auto-Mod] Достигнуто 5 предупреждений",
                    delete_message_days=0,
                )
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
            f"**ЛС доставлено:** {'Да' if dm_sent else 'Нет (закрыты ЛС)'}",
            color=discord.Color.gold(),
        )

        await interaction.followup.send(
            f"✅ Пользователю {member.mention} выдано предупреждение **#{warn_count}**.\n"
            f"**Причина:** {reason}\n"
            f"**Авто-санкция:** {auto_action_text}",
            ephemeral=True,
        )

    @app_commands.command(name="warns", description="Посмотреть активные предупреждения пользователя")
    @app_commands.describe(member="Пользователь для проверки")
    @app_commands.guild_only()
    @app_commands.default_permissions(moderate_members=True)
    async def warns_command(self, interaction: discord.Interaction, member: discord.Member):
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

    @app_commands.command(name="unwarn", description="Снять конкретное предупреждение по его порядковому номеру")
    @app_commands.describe(member="Пользователь", warn_number="Номер предупреждения из списка /warns")
    @app_commands.guild_only()
    @app_commands.default_permissions(moderate_members=True)
    async def unwarn_command(
        self,
        interaction: discord.Interaction,
        member: discord.Member,
        warn_number: app_commands.Range[int, 1, 100],
    ):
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
            f"✅ Предупреждение **#{warn_number}** (`{target_warn['reason']}`) снято с {member.mention}.",
            ephemeral=True,
        )

    @app_commands.command(name="clearwarns", description="Полностью очистить историю предупреждений пользователя")
    @app_commands.describe(member="Пользователь")
    @app_commands.guild_only()
    @app_commands.default_permissions(administrator=True)
    async def clearwarns_command(self, interaction: discord.Interaction, member: discord.Member):
        deleted_count = await self.bot.db.clear_warns(interaction.guild.id, member.id)
        if deleted_count == 0:
            await interaction.response.send_message(
                f"ℹ️ У пользователя {member.mention} и так нет предупреждений.",
                ephemeral=True,
            )
            return

        await send_log(
            self.bot,
            interaction.guild,
            "🧹 Очищена история предупреждений",
            f"**Пользователь:** {member.mention} (`{member.id}`)\n"
            f"**Модератор:** {interaction.user.mention}\n"
            f"**Удалено записей:** {deleted_count}",
            color=discord.Color.green(),
        )

        await interaction.response.send_message(
            f"✅ Удалено **{deleted_count}** предупреждений у {member.mention}.",
            ephemeral=True,
        )

    # --- BAN / UNBAN / KICK / MUTE / UNMUTE ---

    @app_commands.command(name="ban", description="Забанить пользователя на сервере")
    @app_commands.describe(
        member="Пользователь для бана",
        reason="Причина бана",
        delete_days="Удалить сообщения пользователя за последние N дней (0-7)",
    )
    @app_commands.guild_only()
    @app_commands.default_permissions(ban_members=True)
    async def ban_command(
        self,
        interaction: discord.Interaction,
        member: discord.Member,
        reason: str = "Не указана",
        delete_days: app_commands.Range[int, 0, 7] = 0,
    ):
        error = self._check_hierarchy(interaction, member)
        if error:
            await interaction.response.send_message(error, ephemeral=True)
            return

        await interaction.response.defer(ephemeral=True)
        guild = interaction.guild

        dm_sent = await self._notify_dm(
            member,
            guild.name,
            "🔨 Вы были забанены на сервере",
            reason,
        )

        try:
            await member.ban(
                reason=f"[{interaction.user}] {reason}",
                delete_message_seconds=delete_days * 86400,
            )
        except discord.Forbidden:
            await interaction.followup.send("❌ У бота недостаточно прав для бана.", ephemeral=True)
            return
        except discord.HTTPException as e:
            await interaction.followup.send(f"❌ Ошибка Discord API при бане: {e}", ephemeral=True)
            return

        await send_log(
            self.bot,
            guild,
            "🔨 Бан пользователя",
            f"**Нарушитель:** {member} (`{member.id}`)\n"
            f"**Модератор:** {interaction.user.mention} (`{interaction.user.id}`)\n"
            f"**Причина:** {reason}\n"
            f"**Очистка сообщений:** за {delete_days} дн.\n"
            f"**ЛС доставлено:** {'Да' if dm_sent else 'Нет'}",
            color=discord.Color.dark_red(),
        )

        await interaction.followup.send(
            f"✅ Пользователь **{member}** (`{member.id}`) забанен. Причина: {reason}",
            ephemeral=True,
        )

    @app_commands.command(name="unban", description="Разбанить пользователя по его Discord ID")
    @app_commands.describe(user_id="Числовой ID пользователя", reason="Причина разбана")
    @app_commands.guild_only()
    @app_commands.default_permissions(ban_members=True)
    async def unban_command(
        self,
        interaction: discord.Interaction,
        user_id: str,
        reason: str = "Не указана",
    ):
        if not user_id.isdigit():
            await interaction.response.send_message("❌ Укажите корректный числовой ID пользователя.", ephemeral=True)
            return

        await interaction.response.defer(ephemeral=True)
        uid = int(user_id)
        guild = interaction.guild

        try:
            user = await self.bot.fetch_user(uid)
            await guild.unban(user, reason=f"[{interaction.user}] {reason}")
        except discord.NotFound:
            await interaction.followup.send("❌ Пользователь с таким ID не найден в списке банов.", ephemeral=True)
            return
        except discord.Forbidden:
            await interaction.followup.send("❌ У бота нет прав на разбан пользователей.", ephemeral=True)
            return
        except discord.HTTPException as e:
            await interaction.followup.send(f"❌ Ошибка Discord API: {e}", ephemeral=True)
            return

        await send_log(
            self.bot,
            guild,
            "🔓 Разбан пользователя",
            f"**Пользователь:** {user} (`{user.id}`)\n"
            f"**Модератор:** {interaction.user.mention}\n"
            f"**Причина:** {reason}",
            color=discord.Color.green(),
        )

        await interaction.followup.send(
            f"✅ Пользователь **{user}** (`{user.id}`) успешно разбанен.",
            ephemeral=True,
        )

    @app_commands.command(name="kick", description="Выгнать пользователя с сервера")
    @app_commands.describe(member="Пользователь", reason="Причина кика")
    @app_commands.guild_only()
    @app_commands.default_permissions(kick_members=True)
    async def kick_command(
        self,
        interaction: discord.Interaction,
        member: discord.Member,
        reason: str = "Не указана",
    ):
        error = self._check_hierarchy(interaction, member)
        if error:
            await interaction.response.send_message(error, ephemeral=True)
            return

        await interaction.response.defer(ephemeral=True)
        guild = interaction.guild

        dm_sent = await self._notify_dm(
            member,
            guild.name,
            "👢 Вы были кикнуты с сервера",
            reason,
        )

        try:
            await member.kick(reason=f"[{interaction.user}] {reason}")
        except discord.Forbidden:
            await interaction.followup.send("❌ У бота недостаточно прав для кика.", ephemeral=True)
            return
        except discord.HTTPException as e:
            await interaction.followup.send(f"❌ Ошибка Discord API: {e}", ephemeral=True)
            return

        await send_log(
            self.bot,
            guild,
            "👢 Кик пользователя",
            f"**Нарушитель:** {member} (`{member.id}`)\n"
            f"**Модератор:** {interaction.user.mention} (`{interaction.user.id}`)\n"
            f"**Причина:** {reason}\n"
            f"**ЛС доставлено:** {'Да' if dm_sent else 'Нет'}",
            color=discord.Color.orange(),
        )

        await interaction.followup.send(
            f"✅ Пользователь **{member}** кикнут с сервера. Причина: {reason}",
            ephemeral=True,
        )

    @app_commands.command(name="mute", description="Выдать тайм-аут (мут) пользователю")
    @app_commands.describe(
        member="Пользователь",
        duration="Длительность (например: 30s, 10m, 2h, 1d, 1w — максимум 28d)",
        reason="Причина мута",
    )
    @app_commands.guild_only()
    @app_commands.default_permissions(moderate_members=True)
    async def mute_command(
        self,
        interaction: discord.Interaction,
        member: discord.Member,
        duration: str,
        reason: str = "Не указана",
    ):
        error = self._check_hierarchy(interaction, member)
        if error:
            await interaction.response.send_message(error, ephemeral=True)
            return

        delta = parse_duration(duration)
        if delta is None:
            await interaction.response.send_message(
                "❌ Неверный формат длительности. Примеры: `30s`, `10m`, `1h`, `3d`, `1w` (максимум `28d`).",
                ephemeral=True,
            )
            return

        try:
            await member.timeout(delta, reason=f"[{interaction.user}] {reason}")
        except discord.Forbidden:
            await interaction.response.send_message("❌ У бота нет прав `Moderate Members`.", ephemeral=True)
            return
        except discord.HTTPException as e:
            await interaction.response.send_message(f"❌ Ошибка Discord API: {e}", ephemeral=True)
            return

        await self._notify_dm(
            member,
            interaction.guild.name,
            f"🔇 Вам выдан тайм-аут на {duration}",
            reason,
        )

        await send_log(
            self.bot,
            interaction.guild,
            "🔇 Выдан тайм-аут (Мут)",
            f"**Нарушитель:** {member.mention} (`{member.id}`)\n"
            f"**Модератор:** {interaction.user.mention}\n"
            f"**Длительность:** `{duration}`\n"
            f"**Причина:** {reason}",
            color=discord.Color.gold(),
        )

        await interaction.response.send_message(
            f"✅ Пользователю {member.mention} выдан тайм-аут на **{duration}**. Причина: {reason}",
            ephemeral=True,
        )

    @app_commands.command(name="unmute", description="Досрочно снять тайм-аут с пользователя")
    @app_commands.describe(member="Пользователь")
    @app_commands.guild_only()
    @app_commands.default_permissions(moderate_members=True)
    async def unmute_command(self, interaction: discord.Interaction, member: discord.Member):
        error = self._check_hierarchy(interaction, member)
        if error:
            await interaction.response.send_message(error, ephemeral=True)
            return

        if not member.is_timed_out():
            await interaction.response.send_message(
                f"ℹ️ У пользователя {member.mention} нет активного тайм-аута.",
                ephemeral=True,
            )
            return

        try:
            await member.timeout(None, reason=f"[{interaction.user}] Досрочное снятие мута")
        except discord.HTTPException as e:
            await interaction.response.send_message(f"❌ Ошибка Discord API: {e}", ephemeral=True)
            return

        await send_log(
            self.bot,
            interaction.guild,
            "🔊 Снят тайм-аут",
            f"**Пользователь:** {member.mention} (`{member.id}`)\n**Модератор:** {interaction.user.mention}",
            color=discord.Color.green(),
        )

        await interaction.response.send_message(
            f"✅ Тайм-аут с {member.mention} снят.",
            ephemeral=True,
        )

    # --- УПРАВЛЕНИЕ ЧАТОМ И КАРАНТИНОМ ---

    @app_commands.command(name="clear", description="Массовая очистка сообщений в текущем канале")
    @app_commands.describe(
        amount="Количество сообщений для проверки/удаления (от 1 до 100)",
        member="Опционально: удалять сообщения только этого пользователя",
    )
    @app_commands.guild_only()
    @app_commands.default_permissions(manage_messages=True)
    async def clear_command(
        self,
        interaction: discord.Interaction,
        amount: app_commands.Range[int, 1, 100],
        member: Optional[discord.Member] = None,
    ):
        channel = interaction.channel
        if not isinstance(channel, discord.TextChannel):
            await interaction.response.send_message("❌ Команда работает только в текстовых каналах.", ephemeral=True)
            return

        await interaction.response.defer(ephemeral=True)
        check_fn = (lambda m: m.author.id == member.id) if member else (lambda m: True)

        try:
            deleted = await channel.purge(
                limit=amount,
                check=check_fn,
                reason=f"[{interaction.user}] Очистка чата",
            )
        except discord.Forbidden:
            await interaction.followup.send("❌ У бота нет прав `Manage Messages` в этом канале.", ephemeral=True)
            return
        except discord.HTTPException as e:
            await interaction.followup.send(f"❌ Ошибка при удалении сообщений: {e}", ephemeral=True)
            return

        filter_text = f" от пользователя {member.mention}" if member else ""
        await send_log(
            self.bot,
            interaction.guild,
            "🧹 Очистка сообщений",
            f"**Канал:** {channel.mention}\n"
            f"**Модератор:** {interaction.user.mention}\n"
            f"**Удалено сообщений:** `{len(deleted)}`{filter_text}",
            color=discord.Color.blurple(),
        )

        await interaction.followup.send(
            f"✅ Удалено **{len(deleted)}** сообщений{filter_text}.",
            ephemeral=True,
        )

    @app_commands.command(name="lock", description="Заблокировать текущий канал для @everyone")
    @app_commands.describe(reason="Причина блокировки канала")
    @app_commands.guild_only()
    @app_commands.default_permissions(manage_channels=True)
    async def lock_command(
        self,
        interaction: discord.Interaction,
        reason: str = "Экстренная блокировка канала модератором",
    ):
        channel = interaction.channel
        if not isinstance(channel, discord.TextChannel):
            await interaction.response.send_message("❌ Команда работает только в текстовых каналах.", ephemeral=True)
            return

        default_role = interaction.guild.default_role
        overwrite = channel.overwrites_for(default_role)
        overwrite.send_messages = False

        try:
            await channel.set_permissions(default_role, overwrite=overwrite, reason=f"[{interaction.user}] {reason}")
        except discord.Forbidden:
            await interaction.response.send_message("❌ У бота нет прав `Manage Channels`.", ephemeral=True)
            return

        await send_log(
            self.bot,
            interaction.guild,
            "🔒 Канал заблокирован",
            f"**Канал:** {channel.mention}\n**Модератор:** {interaction.user.mention}\n**Причина:** {reason}",
            color=discord.Color.red(),
        )

        await interaction.response.send_message(f"🔒 Канал {channel.mention} закрыт для отправки сообщений.")

    @app_commands.command(name="unlock", description="Открыть текущий канал для @everyone")
    @app_commands.guild_only()
    @app_commands.default_permissions(manage_channels=True)
    async def unlock_command(self, interaction: discord.Interaction):
        channel = interaction.channel
        if not isinstance(channel, discord.TextChannel):
            await interaction.response.send_message("❌ Команда работает только в текстовых каналах.", ephemeral=True)
            return

        default_role = interaction.guild.default_role
        overwrite = channel.overwrites_for(default_role)
        overwrite.send_messages = None

        try:
            await channel.set_permissions(default_role, overwrite=overwrite, reason=f"[{interaction.user}] Разблокировка канала")
        except discord.Forbidden:
            await interaction.response.send_message("❌ У бота нет прав `Manage Channels`.", ephemeral=True)
            return

        await send_log(
            self.bot,
            interaction.guild,
            "🔓 Канал разблокирован",
            f"**Канал:** {channel.mention}\n**Модератор:** {interaction.user.mention}",
            color=discord.Color.green(),
        )

        await interaction.response.send_message(f"🔓 Канал {channel.mention} снова открыт для общения.")

    @app_commands.command(name="slowmode", description="Установить медленный режим в текущем канале")
    @app_commands.describe(seconds="Задержка в секундах (0 — выключить, максимум 21600)")
    @app_commands.guild_only()
    @app_commands.default_permissions(manage_channels=True)
    async def slowmode_command(
        self,
        interaction: discord.Interaction,
        seconds: app_commands.Range[int, 0, 21600],
    ):
        channel = interaction.channel
        if not isinstance(channel, discord.TextChannel):
            await interaction.response.send_message("❌ Команда работает только в текстовых каналах.", ephemeral=True)
            return

        try:
            await channel.edit(slowmode_delay=seconds, reason=f"[{interaction.user}] Изменение slowmode")
        except discord.Forbidden:
            await interaction.response.send_message("❌ У бота нет прав `Manage Channels`.", ephemeral=True)
            return

        status = f"**{seconds} сек.**" if seconds > 0 else "**выключен**"
        await send_log(
            self.bot,
            interaction.guild,
            "⏱️ Изменен медленный режим",
            f"**Канал:** {channel.mention}\n**Модератор:** {interaction.user.mention}\n**Режим:** {status}",
            color=discord.Color.blurple(),
        )

        await interaction.response.send_message(
            f"✅ Медленный режим в канале {channel.mention}: {status}.",
            ephemeral=True,
        )

    @app_commands.command(name="quarantine", description="Вручную отправить пользователя в карантин")
    @app_commands.describe(member="Пользователь", reason="Причина карантина")
    @app_commands.guild_only()
    @app_commands.default_permissions(manage_roles=True)
    async def quarantine_command(
        self,
        interaction: discord.Interaction,
        member: discord.Member,
        reason: str = "Ручная изоляция модератором",
    ):
        error = self._check_hierarchy(interaction, member)
        if error:
            await interaction.response.send_message(error, ephemeral=True)
            return

        await interaction.response.defer(ephemeral=True)
        success = await quarantine_member(
            self.bot,
            interaction.guild,
            member,
            f"Модератор {interaction.user}: {reason}",
        )

        if success:
            await interaction.followup.send(
                f"🔒 Пользователь {member.mention} отправлен в карантин.",
                ephemeral=True,
            )
        else:
            await interaction.followup.send(
                "❌ Не удалось отправить пользователя в карантин. Проверьте, выполнена ли команда `/setup` и находится ли роль бота выше роли `Quarantine`.",
                ephemeral=True,
            )

    @app_commands.command(name="unquarantine", description="Снять роль карантина с пользователя")
    @app_commands.describe(member="Пользователь")
    @app_commands.guild_only()
    @app_commands.default_permissions(manage_roles=True)
    async def unquarantine_command(self, interaction: discord.Interaction, member: discord.Member):
        error = self._check_hierarchy(interaction, member)
        if error:
            await interaction.response.send_message(error, ephemeral=True)
            return

        settings = await self.bot.db.ensure_guild(interaction.guild.id)
        q_role_id = settings.get("quarantine_role_id")
        q_role = interaction.guild.get_role(q_role_id) if q_role_id else None

        if not q_role or q_role not in member.roles:
            await interaction.response.send_message(
                f"ℹ️ Пользователь {member.mention} не находится в карантине.",
                ephemeral=True,
            )
            return

        try:
            await member.remove_roles(q_role, reason=f"[{interaction.user}] Вывод из карантина")
        except discord.Forbidden:
            await interaction.response.send_message("❌ У бота недостаточно прав для снятия роли.", ephemeral=True)
            return

        await send_log(
            self.bot,
            interaction.guild,
            "🔓 Пользователь выпущен из карантина",
            f"**Пользователь:** {member.mention} (`{member.id}`)\n**Модератор:** {interaction.user.mention}",
            color=discord.Color.green(),
        )

        await interaction.response.send_message(
            f"✅ Роль карантина снята с {member.mention}.",
            ephemeral=True,
        )


async def setup(bot):
    await bot.add_cog(ModerationCog(bot))
