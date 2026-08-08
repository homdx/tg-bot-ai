import asyncio
import configparser
import json
import logging
import os
import subprocess
import threading
from datetime import datetime, timezone
from pathlib import Path

from telegram import Update
from telegram.ext import (
    Application,
    CommandHandler,
    ContextTypes,
    MessageHandler,
    filters,
)
from telegram.request import HTTPXRequest

# ---------------- ЗАГРУЗКА КОНФИГА ----------------

CONFIG_PATH = Path(__file__).with_name("config.ini")

config = configparser.ConfigParser()
config.read(CONFIG_PATH, encoding="utf-8")

BOT_TOKEN = config.get("telegram", "bot_token")

# Секция [allowed_users]: ID = комментарий (комментарий только для тебя,
# в логике не используется). configparser.items() возвращает пары
# (ключ, значение) уже строками - ключи приводим к int, сравнение потом
# идёт по числу, не по строке.
ALLOWED_USERS: dict[int, str] = {}
if config.has_section("allowed_users"):
    for user_id_str, comment in config.items("allowed_users"):
        try:
            ALLOWED_USERS[int(user_id_str)] = comment
        except ValueError:
            logging.getLogger(__name__).warning(
                "Пропускаю некорректный ID в [allowed_users]: %r", user_id_str
            )

# Секция [proxy] - тот же формат, что в gsearch-ai/config_vision.ini:
# enabled / host / port. Если секции нет вообще - прокси просто выключен
# (обратная совместимость, конфиг без [proxy] тоже работает).
PROXY_ENABLED = (
    config.has_section("proxy")
    and config.getboolean("proxy", "enabled", fallback=False)
)
PROXY_HOST = config.get("proxy", "host", fallback="127.0.0.1")
PROXY_PORT = config.get("proxy", "port", fallback="1080")
PROXY_USERNAME = config.get("proxy", "username", fallback="")
PROXY_PASSWORD = config.get("proxy", "password", fallback="")
# Дефолт PTB - 5 секунд на connect/read/write, для SOCKS-прокси (особенно
# Tor или цепочки прокси) этого часто не хватает - соединение через прокси
# само по себе медленнее прямого. 30 сек - разумный запас.
PROXY_TIMEOUT_SECONDS = config.getint("proxy", "timeout_seconds", fallback=30)

QA_LOG_PATH = config.get("logging", "qa_log_path", fallback="qa_history.jsonl")

SECOND_SCRIPT_DIRECTORY = config.get("second_script", "directory", fallback=".")
SECOND_SCRIPT_NAME = config.get("second_script", "script", fallback="main.py")
SECOND_SCRIPT_TIMEOUT = config.getint("second_script", "timeout_seconds", fallback=180)

# ---------------------------------------------------

logging.basicConfig(
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
    level=logging.INFO,
)
logger = logging.getLogger(__name__)


class _RedactTokenFilter(logging.Filter):
    """
    httpx на уровне INFO логирует полный URL запроса, включая токен бота
    (например "POST https://api.telegram.org/bot123456:ABC-DEF/getMe").
    Без этого фильтра токен утекал бы в логи/файлы открытым текстом.
    Заменяет "/bot<токен>/" на "/bot***REDACTED***/" в любом сообщении,
    независимо от того, какой логгер его напечатал.
    """

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str) and BOT_TOKEN in record.msg:
            record.msg = record.msg.replace(BOT_TOKEN, "***REDACTED***")
        if record.args:
            record.args = tuple(
                arg.replace(BOT_TOKEN, "***REDACTED***")
                if isinstance(arg, str) else arg
                for arg in record.args
            )
        return True


# Применяем фильтр к корневому логгеру - тогда он ловит записи от ЛЮБОГО
# логгера (httpx, telegram, наш __main__), не нужно вешать на каждый отдельно.
logging.getLogger().addFilter(_RedactTokenFilter())


# Отдельный логгер для истории "кто спросил / что спросил / что ответили".
# Специально НЕ через основной logger (тот пишет в консоль/общий поток) -
# это отдельный файл, одна JSON-строка на обращение, чтобы историю потом
# было легко парсить построчно (json.loads на каждой строке файла).
qa_logger = logging.getLogger("qa_history")
qa_logger.setLevel(logging.INFO)
qa_logger.propagate = False  # не дублировать записи в общий консольный лог
_qa_file_handler = logging.FileHandler(QA_LOG_PATH, encoding="utf-8")
_qa_file_handler.setFormatter(logging.Formatter("%(message)s"))
qa_logger.addHandler(_qa_file_handler)


def log_qa_entry(user, comment: str, question: str, result: dict | None,
                  authorized: bool = True) -> None:
    """
    Пишет одну строку в QA_LOG_PATH: дата/время, кто спросил (ID, username,
    твой комментарий из [allowed_users]), что спросил, и что вернул скрипт
    (final_answer/validator_verdict/success/error).

    authorized=False - для запросов от ID, которых НЕТ в [allowed_users].
    result в этом случае будет None (скрипт не запускался) - в лог всё
    равно попадает ID, username и текст запроса, чтобы ты видел, кто
    стучится, и мог при желании добавить его в [allowed_users].
    """
    entry = {
        "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "authorized": authorized,
        "user_id": user.id,
        "username": user.username,
        "comment": comment,
        "question": question,
        "success": (result or {}).get("success"),
        "final_answer": _clean_final_answer((result or {}).get("final_answer")),
        "validator_verdict": (result or {}).get("validator_verdict"),
        "error": (result or {}).get("error"),
    }
    qa_logger.info(json.dumps(entry, ensure_ascii=False))


def build_proxy_url() -> str | None:
    """
    Собирает URL прокси вида socks5h://user:pass@host:port.

    Схема socks5h (а не socks5) принципиальна - буква "h" заставляет
    резолвить DNS api.telegram.org ЧЕРЕЗ сам прокси, а не локально до
    подключения (тот же приём, что в gsearch-ai/llm_api.py, см.
    _post_via_requests). Без "h" DNS может уйти в обход прокси, и
    Telegram увидит настоящий IP клиента.
    """
    if not PROXY_ENABLED:
        return None

    if not PROXY_HOST or not PROXY_PORT:
        raise ValueError("В config.ini включён [proxy], но не указан host или port.")

    auth = ""
    if PROXY_USERNAME:
        auth = PROXY_USERNAME
        if PROXY_PASSWORD:
            auth += f":{PROXY_PASSWORD}"
        auth += "@"

    return f"socks5h://{auth}{PROXY_HOST}:{PROXY_PORT}"


def build_request(proxy_url: str | None) -> HTTPXRequest:
    """
    Собирает объект запроса для python-telegram-bot с явными таймаутами.

    ВАЖНО: через .proxy()/.get_updates_proxy() на builder'е таймауты не
    настроить - они всегда берут дефолт HTTPXRequest (5 сек на
    connect/read/write, 1 сек на pool). Через SOCKS-прокси 5 секунд часто
    мало, поэтому здесь создаётся HTTPXRequest напрямую с увеличенным
    таймаутом из config.ini ([proxy] timeout_seconds).
    """
    kwargs = dict(
        connect_timeout=PROXY_TIMEOUT_SECONDS,
        read_timeout=PROXY_TIMEOUT_SECONDS,
        write_timeout=PROXY_TIMEOUT_SECONDS,
        pool_timeout=PROXY_TIMEOUT_SECONDS,
    )
    if proxy_url:
        kwargs["proxy"] = proxy_url
    return HTTPXRequest(**kwargs)


# Путь к result.json второго скрипта - main.py (как в обычной ветке через
# write_result_and_exit(), так и в ветке "погода" через
# run_dispatcher_and_exit()) в НЕ-silent (debug/подробном) режиме сохраняет
# итоговый JSON именно сюда, рядом с собой - в SECOND_SCRIPT_DIRECTORY,
# т.к. именно там его SCRIPT_DIR/cwd. В silent-режиме этот файл вообще не
# создаётся - там весь результат уходит ЧИСТЫМ JSON в stdout, и файл не нужен.
RESULT_FILE_PATH = Path(SECOND_SCRIPT_DIRECTORY) / "result.json"

# Когда main.py в ветке "погода" делегирует запрос в dispatcher.py и
# запускает его в НЕ-silent (debug) режиме, dispatcher.py -> skill_runner.py
# печатают кучу служебных строк лога ("[dispatcher] ...", "[skill] ...") в
# СВОЙ stdout. main.py на данный момент (см. run_dispatcher_and_exit) кладёт
# этот stdout ЦЕЛИКОМ в своё поле final_answer, вместо того чтобы вытащить
# оттуда чистый ответ - result.json тогда выглядит как success=true, но
# final_answer это тонны лога, а не 3 строки про погоду. Отдельно от этого,
# ниже по стеку skill_runner.py в debug-режиме сохраняет СВОЙ собственный
# result.json именно с чистым final_answer рядом с собой - в файл
# skill_result.json (см. "[skill] Результат сохранён в skill_result.json" в
# логе). Это резервный путь к нему для fallback-чтения.
SKILL_RESULT_FILE_PATH = Path(SECOND_SCRIPT_DIRECTORY) / "skill_result.json"

# Маркеры служебного лога dispatcher.py/skill_runner.py - если они
# встречаются в final_answer, значит туда попал сырой stdout, а не чистый
# ответ, и текст нужно чистить (см. _clean_final_answer).
_RAW_LOG_MARKERS = ("[dispatcher]", "[skill]")


def _extract_json_from_stdout(stdout: str) -> dict | None:
    """
    Пытается достать финальный JSON из stdout второго скрипта.

    В silent-режиме stdout - это ЧИСТЫЙ JSON и больше ничего, json.loads
    сработает сразу. В debug/подробном режиме stdout - это много строк
    служебного лога, а сам JSON печатается ПОСЛЕДНИМ блоком (см. main.py:
    silent_aware_print(result_json) после "Результат сохранён в ..."),
    поэтому ищем последнее "\n{" - начало JSON-блока на новой строке - и
    парсим от него до конца. Если ничего похожего на JSON не нашли или он
    битый (лог обрубился посередине печати) - возвращаем None, вызывающий
    код тогда пойдёт читать result.json с диска.
    """
    return _extract_last_json_object(stdout)


def _extract_last_json_object(text: str) -> dict | None:
    """
    Общая утилита: ищет в тексте ПОСЛЕДНИЙ JSON-объект, начинающийся с
    новой строки ("\n{"), и пытается его распарсить. Используется и для
    stdout всего процесса (_extract_json_from_stdout), и для очистки
    final_answer, внутрь которого попал вложенный JSON от skill_runner.py
    (см. _clean_final_answer).

    ВАЖНО: используем json.JSONDecoder().raw_decode(), а не json.loads() -
    raw_decode останавливается сразу после закрывающей "}" и не требует,
    чтобы строка на этом заканчивалась. Это принципиально для
    _clean_final_answer: там после вложенного JSON-блока в тексте ещё
    идёт хвост (строка-разделитель "====" и чистый ответ), и обычный
    json.loads() упал бы с "Extra data" на этом хвосте.
    """
    text = (text or "").strip()
    if not text:
        return None
    last_brace = text.rfind("\n{")
    candidate = text[last_brace:].strip() if last_brace >= 0 else text
    try:
        parsed, _end_index = json.JSONDecoder().raw_decode(candidate)
    except json.JSONDecodeError:
        return None
    return parsed if isinstance(parsed, dict) else None


def _extract_after_separator(text: str) -> str | None:
    """
    Запасной способ достать чистый текст, если JSON внутри final_answer
    не нашёлся/не распарсился. skill_runner.py в конце печатает чистый
    ответ, обрамлённый строкой из знаков "=" (см. пример:
    "============================================================").
    Берём содержимое ПОСЛЕ последней такой строки-разделителя - это и
    есть финальный человекочитаемый ответ, без служебных логов.
    """
    lines = text.splitlines()
    separator_indices = [
        i for i, line in enumerate(lines)
        if len(line.strip()) >= 10 and set(line.strip()) == {"="}
    ]
    if not separator_indices:
        return None

    # Сначала пробуем текст ПОСЛЕ последнего разделителя (случай, когда
    # разделитель один и открывает финальный ответ в самом конце).
    last_idx = separator_indices[-1]
    tail = "\n".join(lines[last_idx + 1:]).strip()
    if tail:
        return tail

    # После последнего разделителя пусто - значит он ЗАКРЫВАЮЩИЙ (частый
    # случай: skill_runner.py оборачивает чистый ответ парой "====" сверху
    # и снизу). Тогда берём текст МЕЖДУ последними двумя разделителями.
    if len(separator_indices) >= 2:
        prev_idx = separator_indices[-2]
        between = "\n".join(lines[prev_idx + 1:last_idx]).strip()
        if between:
            return between

    return None


def _clean_final_answer(final_answer: str | None) -> str | None:
    """
    Если final_answer - это НЕ чистый ответ, а сырой stdout dispatcher.py/
    skill_runner.py (случай делегирования через "погода", debug-режим),
    вытаскивает из него настоящий текст ответа. Порядок попыток:

    1. Найти внутри final_answer вложенный JSON-объект (тот, что
       skill_runner.py напечатал как "Результат сохранён в
       skill_result.json") и взять из него поле final_answer.
    2. Если JSON не нашёлся/не распарсился - взять текст после последней
       строки-разделителя "====...====", которую skill_runner.py печатает
       перед финальным чистым ответом.
    3. Если и это не сработало - прочитать skill_result.json с диска и
       взять final_answer оттуда.
    4. Если вообще ничего не помогло - вернуть исходный final_answer как
       есть (лучше показать пользователю "грязный" текст, чем ничего).

    Если в final_answer вообще нет маркеров сырого лога ("[dispatcher]",
    "[skill]") - считаем его уже чистым и не трогаем.
    """
    if not final_answer:
        return final_answer
    if not any(marker in final_answer for marker in _RAW_LOG_MARKERS):
        return final_answer

    nested = _extract_last_json_object(final_answer)
    if nested and nested.get("final_answer"):
        return nested["final_answer"]

    tail = _extract_after_separator(final_answer)
    if tail:
        return tail

    from_disk = _read_skill_result_file()
    if from_disk and from_disk.get("final_answer"):
        return from_disk["final_answer"]

    logger.warning(
        "Не удалось очистить final_answer от служебного лога ни через "
        "вложенный JSON, ни через разделитель '====', ни через %s - "
        "отправляю пользователю как есть.", SKILL_RESULT_FILE_PATH,
    )
    return final_answer


def _read_skill_result_file() -> dict | None:
    """
    Читает skill_result.json с диска - файл, который skill_runner.py
    сохраняет рядом с собой (в SECOND_SCRIPT_DIRECTORY) в debug-режиме, с
    уже чистым final_answer. Тот же принцип, что и _read_result_file()
    для основного result.json, только для вложенного результата скилла.
    """
    if not SKILL_RESULT_FILE_PATH.is_file():
        return None
    try:
        return json.loads(SKILL_RESULT_FILE_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as e:
        logger.error("Не удалось прочитать/распарсить %s: %s", SKILL_RESULT_FILE_PATH, e)
        return None


def _read_result_file() -> dict | None:
    """
    Резервный способ получить результат, когда в stdout JSON найти не
    удалось (типичная ситуация в debug-режиме, когда лога "навалило" так
    много, что либо JSON-блок в stdout обрубился, либо его форма не
    совпала с ожидаемой). Читает result.json, который сам скрипт пишет на
    диск в не-silent режиме. Возвращает None, если файла нет (например,
    скрипт вообще работает в silent-режиме, либо упал до записи) или он
    не парсится как JSON (запись не успела полностью завершиться).
    """
    if not RESULT_FILE_PATH.is_file():
        return None
    try:
        return json.loads(RESULT_FILE_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as e:
        logger.error("Не удалось прочитать/распарсить %s: %s", RESULT_FILE_PATH, e)
        return None


def process_text_real(text: str) -> dict:
    """
    Вызывает второй скрипт (main.py) в ЕГО СОБСТВЕННОЙ директории:
    python3 main.py --topic "текст" (без ручного экранирования кавычек -
    subprocess передаёт text одним аргументом как есть, даже если внутри
    пробелы или спецсимволы).

    Вывод скрипта СТРИМИТСЯ построчно в консоль бота в реальном времени
    (через print с flush=True) по мере поступления - а не показывается
    одним куском только после завершения, как было раньше с
    subprocess.run(capture_output=True): тот полностью проглатывал stdout
    до конца работы процесса, поэтому в консоли бота вообще ничего не
    было видно, пока main.py не отработает целиком (~12+ сек и больше).
    Одновременно с печатью в консоль весь вывод копится в буфер - он же
    потом используется для разбора итогового JSON.

    Второй скрипт возвращает один JSON-объект вида:
      {"success": true/false, "final_answer": "...",
       "validator_verdict": "...", "error": null или "текст ошибки", ...}
    - либо чистым в stdout (silent-режим), либо (в debug/подробном режиме,
    когда stdout завален строками лога) последним блоком в stdout И
    дополнительно в файле result.json рядом со скриптом - на этот файл и
    переключаемся, если распарсить JSON из stdout не получилось.

    cwd=SECOND_SCRIPT_DIRECTORY важен - скрипт может рассчитывать на свои
    относительные пути (свой config.ini, свои данные и т.п.), поэтому
    запускаем его именно из его папки, а не из папки бота.

    Эта функция БЛОКИРУЮЩАЯ (ждёт завершения процесса синхронно) -
    вызывающий код должен запускать её через asyncio.to_thread, иначе она
    заморозит весь event loop бота на всё время работы скрипта.
    """
    # Удаляем result.json от ПРЕДЫДУЩЕГО запуска ДО старта скрипта - иначе,
    # если ТЕКУЩИЙ прогон упадёт раньше, чем успеет что-либо записать (или
    # вообще не дойдёт до записи результата), мы рискуем прочитать и
    # отдать пользователю СТАРЫЙ файл, как будто это ответ на его текущий
    # вопрос. missing_ok=True - если файла и не было, это не ошибка.
    try:
        RESULT_FILE_PATH.unlink(missing_ok=True)
    except OSError as e:
        logger.warning("Не удалось удалить старый %s: %s", RESULT_FILE_PATH, e)

    cmd = ["python3", "-u", SECOND_SCRIPT_NAME, "--topic", text]
    logger.info("Запускаю: %s (cwd=%s)", " ".join(cmd), SECOND_SCRIPT_DIRECTORY)

    # ВАЖНО про буферизацию: когда stdout процесса - это pipe (не
    # терминал), CPython САМ переключает print() в блочную буферизацию
    # (обычно ~8 КБ) вместо построчной - то есть даже если main.py
    # печатает строки одну за другой, наружу (в pipe) они выталкиваются
    # только когда буфер заполнится или процесс завершится. Из-за этого
    # построчное чтение здесь ничего не спасало - в консоли бота ничего
    # не появлялось, пока main.py полностью не отработает.
    # Флаг "-u" переключает stdout/stderr САМОГО main.py в unbuffered-режим,
    # а PYTHONUNBUFFERED=1 в env унаследуется ЛЮБЫМ вложенным subprocess,
    # который main.py сам запускает (например dispatcher.py -> внутри
    # него ещё subprocess на skill_runner.py) - без переменной окружения
    # "-u" сработал бы только для самого main.py, а вложенные питоны
    # снова буферизовались бы блочно.
    env = os.environ.copy()
    env.setdefault("PYTHONUNBUFFERED", "1")

    proc = subprocess.Popen(
        cmd,
        cwd=SECOND_SCRIPT_DIRECTORY,
        stdout=subprocess.PIPE,
        # Сливаем stderr в тот же поток, что и stdout - трейсбеки и лог
        # печатаются в консоль бота в ТОМ ЖЕ порядке, в котором их выдал
        # бы сам main.py в обычном терминале, а не отдельным куском в
        # конце. Заодно не нужно вычитывать два потока параллельно, чтобы
        # не словить дедлок на переполненном pipe.
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        bufsize=1,  # построчная буферизация - строка печатается сразу по готовности, а не пачкой
        env=env,
    )

    lines: list[str] = []

    def _stream_reader() -> None:
        # Читаем построчно и СРАЗУ печатаем в консоль (flush=True) - это
        # и даёт видимость вывода main.py в реальном времени, пока он
        # ещё работает, а не только после завершения.
        for line in proc.stdout:
            print(line, end="", flush=True)
            lines.append(line)

    reader_thread = threading.Thread(target=_stream_reader, daemon=True)
    reader_thread.start()

    try:
        proc.wait(timeout=SECOND_SCRIPT_TIMEOUT)
    except subprocess.TimeoutExpired:
        # Таймаут - убиваем процесс, дожидаемся, пока читающий поток
        # доберёт то, что успело прийти в pipe до убийства, и пробрасываем
        # исключение дальше - handle_message() его уже умеет ловить.
        proc.kill()
        proc.wait()
        reader_thread.join(timeout=5)
        raise subprocess.TimeoutExpired(cmd, SECOND_SCRIPT_TIMEOUT)

    reader_thread.join(timeout=5)
    stdout = "".join(lines)

    parsed = _extract_json_from_stdout(stdout)
    if parsed is None:
        # В stdout не нашли валидный JSON (типичная ситуация в
        # debug-режиме - слишком много служебных строк лога) - пробуем
        # запасной вариант: файл result.json на диске.
        parsed = _read_result_file()
    if parsed is not None:
        return parsed

    # Ни stdout, ни result.json на диске не дали результат - значит скрипт
    # либо упал ДО того, как успел что-либо записать (например, не
    # запустился Chrome), либо завершился без результата. Не пытаемся
    # угадывать ответ - честно говорим, что поиск не удался.
    logger.error("Скрипт завершился с кодом %s, результат не получен ни из "
                  "stdout, ни из %s.", proc.returncode, RESULT_FILE_PATH)
    if proc.returncode != 0:
        detail = stdout.strip()[-500:]
        error_text = f"Поиск не удался: скрипт упал с кодом {proc.returncode}"
        if detail:
            error_text += f": {detail}"
    else:
        error_text = "Поиск не удался: скрипт не вернул результат ни в stdout, ни в result.json."

    return {
        "success": False,
        "final_answer": None,
        "validator_verdict": None,
        "error": error_text,
    }


async def start_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    user = update.effective_user
    comment = ALLOWED_USERS.get(user.id, "не в списке")
    logger.info("Команда /start от user_id=%s (%s) [%s]", user.id, user.username, comment)

    if user.id not in ALLOWED_USERS:
        log_qa_entry(user, comment, "/start", result=None, authorized=False)
        return

    await update.message.reply_text("Бот запущен и готов принимать сообщения.")


async def handle_message(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    user = update.effective_user
    text = update.message.text
    comment = ALLOWED_USERS.get(user.id, "не в списке")

    logger.info("Сообщение от user_id=%s (%s) [%s]: %s", user.id, user.username, comment, text)

    if user.id not in ALLOWED_USERS:
        log_qa_entry(user, comment, text, result=None, authorized=False)
        # Можно раскомментировать ответ, если нужно уведомление.
        # await update.message.reply_text("Доступ запрещён.")
        return

    # Сообщаем пользователю, что запрос принят и обработка началась, ДО
    # запуска второго скрипта - иначе он видит тишину на все время работы
    # main.py (~12+ сек, а то и дольше), и непонятно, бот вообще получил
    # сообщение или завис. chat_action "typing" - это статус "печатает..."
    # в самом Telegram (виден рядом с именем бота), держится ~5 сек, поэтому
    # его недостаточно на весь долгий прогон - обычным текстовым
    # сообщением сообщаем явно и один раз.
    try:
        await context.bot.send_chat_action(chat_id=update.effective_chat.id, action="typing")
    except Exception as e:
        # Не критично для основной логики - если статус "печатает..." не
        # отправился (сетевой сбой и т.п.), не прерываем обработку запроса.
        logger.warning("Не удалось отправить chat_action 'typing': %s", e)
    await update.message.reply_text("Принял, ищу ответ...")

    # subprocess.run внутри process_text_real блокирующий и может идти
    # десятки секунд (см. пример duration_seconds=12.6) - без to_thread
    # это заморозило бы весь event loop бота, и он не смог бы отвечать
    # на другие апдейты (да и Telegram getUpdates перестал бы опрашиваться)
    # на всё это время.
    try:
        result = await asyncio.to_thread(process_text_real, text)
    except subprocess.TimeoutExpired:
        logger.error("Второй скрипт превысил таймаут %s сек", SECOND_SCRIPT_TIMEOUT)
        log_qa_entry(user, comment, text, {
            "success": False,
            "final_answer": None,
            "validator_verdict": None,
            "error": f"Таймаут {SECOND_SCRIPT_TIMEOUT} сек",
        })
        await update.message.reply_text(
            f"Скрипт не уложился в {SECOND_SCRIPT_TIMEOUT} сек, прервал ожидание."
        )
        return

    log_qa_entry(user, comment, text, result)

    if not result.get("success"):
        error_text = result.get("error") or "Скрипт вернул success=false без деталей."
        await update.message.reply_text(f"Ошибка обработки: {error_text}")

        # success=false не всегда значит "нет данных" - типичный случай:
        # main.py сходил, нашёл ответ, но ВАЛИДАТОР (отдельный LLM-запрос
        # в конце пайплайна) счёл его похожим на галлюцинацию и поставил
        # success=false с error="validator flagged result as hallucination".
        # При этом result всё равно содержит и сам ответ (final_answer), и
        # подробный вердикт валидатора (validator_verdict) - это ценная
        # информация (пользователь сам решит, доверять ответу или нет), и
        # раньше она просто терялась - после короткой строки "Ошибка
        # обработки: ..." return обрывал обработку, до final_answer/
        # validator_verdict дело не доходило вообще. Показываем оба поля,
        # если они есть, но помечаем как непроверенные.
        final_answer = _clean_final_answer(result.get("final_answer"))
        validator_verdict = result.get("validator_verdict")
        if final_answer:
            await update.message.reply_text("Черновой ответ (не прошёл проверку валидатором):")
            await send_long_text(update, final_answer)
        if validator_verdict:
            await update.message.reply_text("Вердикт валидатора:")
            await send_long_text(update, validator_verdict)
        return

    final_answer = _clean_final_answer(result.get("final_answer"))
    validator_verdict = result.get("validator_verdict")

    if final_answer:
        await send_long_text(update, final_answer)
    if validator_verdict:
        await send_long_text(update, validator_verdict)

    if not final_answer and not validator_verdict:
        await update.message.reply_text("Скрипт завершился успешно, но не вернул текста.")


TELEGRAM_MESSAGE_LIMIT = 4096


async def send_long_text(update: Update, text: str, limit: int = TELEGRAM_MESSAGE_LIMIT) -> None:
    """
    Отправляет текст одним сообщением, если он укладывается в лимит
    Telegram (4096 символов), иначе режет на несколько сообщений.

    Режем по границам строк, чтобы не рвать текст посреди слова/абзаца:
    копим строки в chunk, пока не превысим limit, тогда отправляем
    накопленное и начинаем новый chunk. Если ОДНА строка сама длиннее
    limit (редкий случай, но теоретически возможен) - режем её жёстко по
    символам, иначе reply_text упадёт с BadRequest на этой строке.
    """
    lines = text.split("\n")
    chunk = ""
    for line in lines:
        candidate = f"{chunk}\n{line}" if chunk else line
        if len(candidate) <= limit:
            chunk = candidate
            continue
        if chunk:
            await update.message.reply_text(chunk)
            chunk = ""
        while len(line) > limit:
            await update.message.reply_text(line[:limit])
            line = line[limit:]
        chunk = line
    if chunk:
        await update.message.reply_text(chunk)


def main() -> None:
    proxy_url = build_proxy_url()

    if proxy_url:
        logger.info(
            "Использую SOCKS5-прокси: socks5h://%s:%s (таймаут %s сек)",
            PROXY_HOST, PROXY_PORT, PROXY_TIMEOUT_SECONDS,
        )

    # Два отдельных request-объекта, как рекомендует сама библиотека:
    # request - обычные вызовы API (sendMessage и т.п.)
    # get_updates_request - отдельно для long-polling (getUpdates), у него
    # свой пул соединений, не должен блокироваться обычными вызовами.
    app = (
        Application.builder()
        .token(BOT_TOKEN)
        .request(build_request(proxy_url))
        .get_updates_request(build_request(proxy_url))
        .build()
    )
    app.add_handler(CommandHandler("start", start_command))
    app.add_handler(MessageHandler(filters.TEXT & ~filters.COMMAND, handle_message))

    logger.info("Бот запущен, жду сообщений...")
    app.run_polling()


if __name__ == "__main__":
    main()
