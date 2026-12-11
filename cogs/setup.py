import discord
from discord import app_commands
from discord.ext import commands
from typing import Union


class SettingsToggleView(discord.ui.View):
    def __init__(self, bot, guild_id: int, owner_id: int):
        super().__init__(timeout=180)
        self.bot = bot
        self.guild_id = guild_id
        self.owner_id = owner_id

    async def interaction_check(self, interaction: discord.Interaction) -> bool:
        if interaction.user.id != self.owner_id and not interaction.user.guild_permissions.administrator:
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


async def build_settings_embed(bot, guild: discord.Guild) -> discord.Embed:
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


class SetupCog(commands.Cog):
    def __init__(self, bot):
        self.bot = bot

    whitelist_group = app_commands.Group(
        name="whitelist",
        description="Управление белым списком безопасности (только владелец сервера)",
        guild_only=True,
    )

    @app_commands.command(
        name="setup",
        description="Автоматическая настройка защиты: канал логов, роль и канал карантина",
    )
    @app_commands.guild_only()
    @app_commands.default_permissions(administrator=True)
    async def setup_command(self, interaction: discord.Interaction):
        if interaction.user.id != interaction.guild.owner_id and not interaction.user.guild_permissions.administrator:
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
                f"⚠️ **Важно:** Переместите роль **{guild.me.top_role.name}** в настройках сервера выше ролей модераторов, чтобы бот мог снимать с них права при взломе.",
                ephemeral=True,
            )
        except discord.Forbidden:
            await interaction.followup.send(
                "❌ Боту не хватает прав (`Manage Roles` / `Manage Channels`) для завершения настройки.",
                ephemeral=True,
            )

    @app_commands.command(name="set-logs", description="Назначить существующий канал для логов безопасности")
    @app_commands.guild_only()
    @app_commands.default_permissions(administrator=True)
    async def set_logs(self, interaction: discord.Interaction, channel: discord.TextChannel):
        await self.bot.db.update_setting(interaction.guild.id, "log_channel_id", channel.id)
        await interaction.response.send_message(
            f"✅ Канал логов успешно изменен на {channel.mention}.",
            ephemeral=True,
        )

    @app_commands.command(name="settings", description="Просмотр и управление модулями защиты сервера")
    @app_commands.guild_only()
    @app_commands.default_permissions(administrator=True)
    async def settings_command(self, interaction: discord.Interaction):
        embed = await build_settings_embed(self.bot, interaction.guild)
        view = SettingsToggleView(self.bot, interaction.guild.id, interaction.guild.owner_id)
        await interaction.response.send_message(embed=embed, view=view, ephemeral=True)

    @whitelist_group.command(name="add", description="Добавить пользователя или роль в белый список")
    async def whitelist_add(
        self,
        interaction: discord.Interaction,
        target: Union[discord.Member, discord.Role],
    ):
        if interaction.user.id != interaction.guild.owner_id:
            await interaction.response.send_message(
                "❌ Изменять Whitelist может **только владелец сервера**.",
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
        if interaction.user.id != interaction.guild.owner_id:
            await interaction.response.send_message(
                "❌ Изменять Whitelist может **только владелец сервера**.",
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
        if interaction.user.id != interaction.guild.owner_id:
            await interaction.response.send_message(
                "❌ Просматривать Whitelist может **только владелец сервера**.",
                ephemeral=True,
            )
            return

        entries = await self.bot.db.get_whitelist(interaction.guild.id)
        if not entries:
            await interaction.response.send_message(
                "📋 Белый список пуст. Доверенным по умолчанию является только владелец сервера.",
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


async def setup(bot):
    await bot.add_cog(SetupCog(bot))
