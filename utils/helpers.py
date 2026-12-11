import logging
import discord
from datetime import datetime, timezone
from typing import Optional

logger = logging.getLogger("SentinelBot.Helpers")


def can_bot_act_on(guild: discord.Guild, target: discord.Member) -> bool:
    """Проверяет иерархию ролей: может ли бот применить санкции к участнику."""
    if target.id == guild.owner_id or target.id == guild.me.id:
        return False
    return guild.me.top_role > target.top_role


async def is_trusted(bot, guild: discord.Guild, member: Optional[discord.Member]) -> bool:
    """Проверяет, является ли участник владельцем сервера, самим ботом или в Whitelist."""
    if member is None:
        return False
    if member.id == guild.owner_id or member.id == guild.me.id:
        return True
    role_ids = [r.id for r in member.roles if not r.is_default()]
    return await bot.db.is_whitelisted(guild.id, member.id, role_ids)


async def send_log(
    bot,
    guild: discord.Guild,
    title: str,
    description: str,
    color: discord.Color = discord.Color.red(),
    fields: Optional[list[tuple[str, str, bool]]] = None,
) -> None:
    """Отправляет структурированное уведомление в канал логов сервера."""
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
    if fields:
        for name, value, inline in fields:
            embed.add_field(name=name, value=value, inline=inline)
    embed.set_footer(text=f"Server ID: {guild.id}")

    try:
        await channel.send(embed=embed)
    except discord.HTTPException as e:
        logger.warning(f"[{guild.id}] Не удалось отправить лог: {e}")


async def quarantine_member(
    bot,
    guild: discord.Guild,
    member: discord.Member,
    reason: str,
) -> bool:
    """Снимает все роли с нарушителя и выдает роль Quarantine."""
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
    except discord.Forbidden:
        logger.error(f"[{guild.id}] Forbidden при выдаче карантина {member.id}")
        return False
    except discord.HTTPException as e:
        logger.error(f"[{guild.id}] HTTPException при выдаче карантина {member.id}: {e}")
        return False
