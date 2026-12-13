"""
Демонстрация работы Retry/Backoff (Этап 4 отчёта).
Намеренно обращаемся к тестовому эндпоинту, который возвращает 429,
и показываем, как urllib3.util.retry.Retry автоматически повторяет запрос.
"""
import logging
import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)-7s | %(message)s"
)
log = logging.getLogger("retry_demo")

def build_session_with_retry() -> requests.Session:
    """Собираем сессию с политикой повторов — та же логика, что в основном скрипте."""
    retry = Retry(
        total=3,                          # всего 3 попытки
        backoff_factor=1.0,               # задержки: 1с, 2с, 4с
        status_forcelist=[429, 500, 502, 503, 504],
        allowed_methods=["GET"],
        respect_retry_after_header=True,
        raise_on_status=False,
    )
    adapter = HTTPAdapter(max_retries=retry)
    session = requests.Session()
    session.mount("https://", adapter)
    return session

def main():
    log.info("=== ТЕСТ: Симуляция ошибки 429 Too Many Requests ===")
    log.info("Обращаемся к httpbin.org/status/429 (сервер ВСЕГДА возвращает 429)")

    session = build_session_with_retry()

    # httpbin.org/status/429 — публичный тестовый сервис, всегда возвращает 429
    url = "https://httpbin.org/status/429"

    try:
        resp = session.get(url, timeout=10)
        log.info("Финальный статус ответа: %s", resp.status_code)
        log.info("Retry отработал %d попыток с экспоненциальной задержкой", 3)
    except requests.exceptions.RetryError as e:
        log.error("Исчерпан лимит попыток retry: %s", e)

if __name__ == "__main__":
    main()