import asyncio
import logging
import os
import signal
import sys
import discord
from discord.ext import commands
from dotenv import load_dotenv
from utils.database import Database

# Загрузка переменных из .env при локальном тестировании
load_dotenv()

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger("SentinelBot")

EXTENSIONS = [
    "cogs.setup",
    "cogs.antinuke",
    "cogs.antiraid",
    "cogs.antispam",
    "cogs.moderation",
]


class SentinelBot(commands.Bot):
    def __init__(self):
        intents = discord.Intents.default()
        intents.members = True          # Для Anti-Raid, Anti-Bot и отслеживания ролей
        intents.message_content = True  # Для фильтрации спама и инвайт-ссылок
        intents.moderation = True       # Для чтения Audit Log
        intents.guilds = True

        super().__init__(
            command_prefix=commands.when_mentioned,
            intents=intents,
            help_command=None,
        )
        self.db = Database("data/sentinel.db")

    async def setup_hook(self) -> None:
        await self.db.connect()
        logger.info("База данных SQLite инициализирована.")

        for ext in EXTENSIONS:
            try:
                await self.load_extension(ext)
                logger.info(f"Загружен модуль: {ext}")
            except Exception as e:
                logger.exception(f"Ошибка загрузки модуля {ext}: {e}")

        try:
            synced = await self.tree.sync()
            logger.info(f"Синхронизировано {len(synced)} Slash-команд.")
        except Exception as e:
            logger.exception(f"Ошибка синхронизации Slash-команд: {e}")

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
        logger.info("Завершение работы бота, закрытие соединений...")
        await self.db.close()
        await super().close()


async def main() -> None:
    token = os.getenv("DISCORD_TOKEN")
    if not token:
        logger.critical("Переменная окружения DISCORD_TOKEN не найдена! Остановка запуска.")
        sys.exit(1)

    bot = SentinelBot()

    # Корректная обработка остановки контейнера на хостинге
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
