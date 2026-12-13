"""ПЗ8. Запуск: python pz8_collect_full_reviews.py [--channel msedge].

Без --channel используется Chromium из python -m playwright install chromium.
Чекпоинт сохраняет снимок каждого курса. При повторном запуске полные
курсы пропускаются, остальные загружаются заново в порядке DOM.
"""
import argparse
import csv
import json
import logging
import re
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import unquote, urlsplit

HOME_DIR = Path(__file__).resolve().parent
BASE = "https://omshub.org"
COURSES = ("CS-6262", "CS-6476", "CS-7643", "CS-6300", "CS-6200", "CS-6515")
CONTROL = "CS-6310"
ROBOTS = HOME_DIR / "pz8_robots_txt_copy.txt"
CHECKPOINT = HOME_DIR / "pz8_checkpoint.jsonl"
FIELDS = (
    "course_id", "course_name", "semester", "review_date", "workload_hrs",
    "difficulty", "overall", "verified_gt", "legacy", "body_words",
    "page_position", "collected_at_utc", "source_url",
)
DUP_FIELDS = FIELDS[:7] + ("body_words", "page_position")
MAX_ROUNDS = 60
MAX_DATE_INVERSIONS = 2
CARD = 'div[data-review-card="true"]'
TOTAL = re.compile(r"\b([\d,]+)\s+of\s+([\d,]+)\s+reviews?\b", re.I)
BLOCK = re.compile(
    r"verify (that )?you are human|attention required|access denied|"
    r"too many requests|just a moment|captcha|request blocked|checking your browser",
    re.I,
)
LOG = logging.getLogger("pz8")


class StopCollection(Exception):
    """Причина остановки всего сбора, пригодная для журнала."""


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def url_allowed(url, navigation=False):
    parsed = urlsplit(url)
    path = unquote(parsed.path).lower()
    if parsed.scheme != "https" or parsed.netloc != "omshub.org":
        return False
    if path in ("/api", "/user") or path.startswith(("/api/", "/user/")):
        return False
    return not navigation or parsed.path in {
        "/", "/robots.txt", *(f"/course/{code}" for code in (*COURSES, CONTROL))
    }


class BrowserGuard:
    def __init__(self):
        self.reason = None
        self.loading_more = False

    def stop(self, reason):
        if self.reason is None:
            self.reason = reason
            LOG.error(reason)

    def check(self, page=None):
        if page is not None and not self.reason:
            if BLOCK.search(page.title()) or page.locator(
                'iframe[src*="captcha"], iframe[src*="challenges.cloudflare.com"], '
                '#challenge-form, .g-recaptcha, .h-captcha, .cf-turnstile'
            ).count():
                self.stop("Обнаружена CAPTCHA или страница блокировки.")
            elif page.get_by_text(BLOCK).filter(visible=True).count():
                # Исключаем совпадения внутри текстов отзывов.
                if page.evaluate(
                    """([pattern, card]) => {
                      const match = new RegExp(pattern, "i");
                      return [...document.querySelectorAll("main p, h1, h2, [role=alert]")]
                        .some(el => !el.closest(card) && el.getClientRects().length &&
                                    match.test(el.innerText));
                    }""", [BLOCK.pattern, CARD]
                ):
                    self.stop("Обнаружено сообщение о блокировке.")
        if self.reason:
            raise StopCollection(self.reason)

    def route(self, route):
        request = route.request
        navigation = request.is_navigation_request()
        if self.reason:
            route.abort()
            return
        if self.is_pagination_request(request):
            route.continue_()
            return
        if not url_allowed(request.url, navigation):
            parsed = urlsplit(request.url)
            if parsed.hostname in ("omshub.org", "www.omshub.org") or navigation:
                self.stop("Интерфейс попытался открыть запрещённый путь. Запрос отменён.")
            route.abort()
            return
        try:
            # Каждый переход проверяется отдельно. Playwright не вызывает
            # route повторно при автоматическом HTTP-редиректе.
            response = route.fetch(max_redirects=0, max_retries=0, timeout=15000)
            if response.status in (403, 429):
                self.stop(f"OMSHub вернул HTTP {response.status}.")
            if 300 <= response.status < 400 and "location" in response.headers:
                self.stop("OMSHub вернул HTTP-редирект. Переход отменён.")
            if response.headers.get("cf-mitigated") == "challenge":
                self.stop("OMSHub вернул страницу проверки Cloudflare.")
            if self.reason:
                route.abort()
            else:
                route.fulfill(response=response)
        except Exception as exc:
            self.stop(f"Сетевой запрос не завершён ({type(exc).__name__}).")
            route.abort()

    def is_pagination_request(self, request):
        parsed = urlsplit(request.url)
        return (
            self.loading_more
            and request.method == "GET"
            and request.resource_type in ("fetch", "xhr")
            and not request.is_navigation_request()
            and parsed.scheme == "https"
            and parsed.netloc in ("omshub.org", "www.omshub.org")
            and parsed.path == "/api/reviews/recent"
        )

    def observe_response(self, response):
        if urlsplit(response.url).hostname not in ("omshub.org", "www.omshub.org"):
            return
        if response.status in (403, 429):
            self.stop(f"OMSHub вернул HTTP {response.status}.")
        if response.headers.get("cf-mitigated") == "challenge":
            self.stop("OMSHub вернул страницу проверки Cloudflare.")

    def goto(self, page, url):
        self.check()
        if not url_allowed(url, navigation=True):
            raise StopCollection("Запрещённый URL перехода.")
        try:
            response = page.goto(url, wait_until="domcontentloaded", timeout=25000)
        except Exception:
            self.check()
            raise StopCollection("Не удалось открыть разрешённую страницу OMSHub.") from None
        self.check()
        if response is None or response.status != 200:
            status = response.status if response is not None else "нет ответа"
            raise StopCollection(f"Страница OMSHub недоступна (HTTP {status}).")
        return response


def parse_cards(page, code, url):
    data = page.locator(CARD).evaluate_all(
        r"""cards => cards.map(card => {
          const values = selector => [...card.querySelectorAll(selector)]
            .map(el => el.innerText.trim());
          return {
            badges: values("span.mantine-Badge-label"),
            courses: values('p[data-size="md"]'),
            date: values('p[data-size="xs"]').find(value => /^\d{1,2}\/\d{1,2}\/\d{4}$/.test(value)),
            stats: values('p[data-size="lg"]').slice(0, 3),
            body: card.querySelector("div.review-body")?.innerText ?? null,
          };
        })"""
    )
    collected = utc_now()
    rows = []
    for index, card in enumerate(data):
        prefix = f"{code}:"
        name = next((line[len(prefix):].strip() for line in card["courses"]
                     if line.startswith(prefix)), None)
        badges = card["badges"]
        tokens = [re.search(r"\d+(?:\.\d+)?", item) for item in card["stats"]]
        values = [float(t[0]) if "." in t[0] else int(t[0]) for t in tokens if t]
        try:
            date = datetime.strptime(card.get("date") or "", "%m/%d/%Y").date().isoformat()
        except ValueError:
            date = None
        if not (name and badges and date and len(values) == 3 and card["body"] is not None):
            LOG.warning("%s: карточка %d не разобрана полностью.", code, index)
            continue
        flags = {label.casefold() for label in badges[1:]}
        rows.append(dict(zip(FIELDS, (
            code, name, badges[0].upper(), date, *values, "verified" in flags,
            "legacy" in flags, len(card["body"].split()), index, collected, url,
        ))))
    return rows, len(data)


def wait_for_growth(page, guard, old_count, timeout):
    try:
        page.wait_for_function(
            "([css, count]) => document.querySelectorAll(css).length > count",
            arg=[CARD, old_count], timeout=6000,
        )
    except timeout:
        pass
    guard.check(page)


def capture(page, guard, code, save, timeout):
    url = f"{BASE}/course/{code}"
    rows, card_count, total = [], 0, None
    reason, stable, rounds = "MAX_ROUNDS=60", 0, 0
    try:
        guard.goto(page, url)
        guard.check(page)
        counter = page.locator('p[data-size="sm"]').filter(has_text=TOTAL).first
        counter.wait_for(state="visible", timeout=15000)
        guard.check(page)
        total = int(TOTAL.search(counter.inner_text())[2].replace(",", ""))
        if total:
            page.locator(CARD).first.wait_for(state="visible", timeout=15000)
        rows, card_count = parse_cards(page, code, url)
        button = page.get_by_role("button", name="Load more reviews", exact=True)
        for _ in range(MAX_ROUNDS):
            if code == CONTROL and len(legacy_examples(rows)) >= 3:
                reason = "найдены примеры Legacy"
                break
            if not button.is_visible():
                reason = "кнопка исчезла"
                break
            guard.check(page)
            guard.loading_more = True
            try:
                button.click(timeout=6500)
                rounds += 1
                wait_for_growth(page, guard, card_count, timeout)
            finally:
                guard.loading_more = False
            page.wait_for_timeout(750)
            guard.check(page)
            new_rows, new_count = parse_cards(page, code, url)
            stable = stable + 1 if new_count <= card_count else 0
            rows, card_count = new_rows, new_count
            total = int(TOTAL.search(counter.inner_text())[2].replace(",", ""))
            LOG.info("%s: после клика %d карточек %d/%d.", code, rounds, card_count, total)
            if stable >= 3:
                reason = "три раунда без прироста"
                break
    except StopCollection as exc:
        reason = str(exc)
        raise
    except Exception as exc:
        try:
            guard.check(page)
        except StopCollection as blocked:
            reason = str(blocked)
            raise
        reason = f"сбой чтения страницы ({type(exc).__name__})"
        if total is None:
            raise StopCollection(f"{code}: {reason}.") from None
    finally:
        if code == CONTROL:
            examples = legacy_examples(rows)
            details = ", ".join(f"{r['page_position']}={r['review_date']}" for r in examples[:5])
            status = "пройдена" if len(examples) >= 3 else "не подтверждена"
            save(f"CS-6310: проверка Legacy за 2016–2020 {status}. "
                 f"Примеры page_position=дата: {details or 'нет'}. {reason}.")
        else:
            save(code, rows, card_count, total, rounds, reason)


def legacy_examples(rows):
    return [r for r in rows if r["legacy"] and 2016 <= int(r["review_date"][:4]) <= 2020]


def report_course(code, entry):
    rows = entry["rows"]
    count = len(rows)
    total = entry["total"]
    inversions = [
        f"{a['page_position']} ({a['review_date']}) → {b['page_position']} ({b['review_date']})"
        for a, b in zip(rows, rows[1:]) if b["review_date"] > a["review_date"]
    ]
    duplicates = count - len({tuple(row[key] for key in DUP_FIELDS) for row in rows})
    matched = total is not None and count == entry["card_count"] == total
    quality = matched and not duplicates and len(inversions) <= MAX_DATE_INVERSIONS
    fractions = ", ".join(
        f"{key}={sum(row[key] for row in rows)}/{count} "
        f"({sum(row[key] for row in rows) / count:.1%})"
        if count else f"{key}=н/д" for key in ("legacy", "verified_gt")
    )
    result = (
        f"{code}: {count}/{total if total is not None else 'н/д'} "
        f"({'полный' if quality else 'неполный'}), {entry['reason']}. "
        f"Карточек DOM: {entry['card_count']}; совпадение с M: {'да' if matched else 'нет'}; "
        f"кликов: {entry['rounds']}; дубликатов: {duplicates}; "
        f"нарушения порядка дат ({len(inversions)}, допуск {MAX_DATE_INVERSIONS}): "
        f"{', '.join(inversions) or 'нет'}; {fractions}."
    )
    return quality, result


def atomic_write(path, content, encoding="utf-8"):
    temp = path.with_suffix(path.suffix + ".tmp")
    temp.write_text(content, encoding=encoding)
    temp.replace(path)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--channel", choices=("msedge", "chrome"))
    args = parser.parse_args()
    logging.Formatter.converter = time.gmtime
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s UTC | %(levelname)s | %(message)s",
        handlers=[logging.FileHandler(HOME_DIR / "pz8_collection.log", encoding="utf-8"),
                  logging.StreamHandler()],
    )
    LOG.info("Старт ПЗ8.")
    entries = {}
    if CHECKPOINT.exists():
        for line in CHECKPOINT.read_text(encoding="utf-8").splitlines():
            entry = json.loads(line)
            entries[entry["course"]] = entry
    robots_status = "robots.txt не получен в текущем запуске"
    control = "CS-6310: проверка Legacy не выполнялась."
    run_reason = "Обход завершён."

    def save(code, rows, cards, total, clicks, reason):
        entry = dict(course=code, rows=rows, card_count=cards, total=total,
                     rounds=clicks, reason=reason)
        previous = entries.get(code)
        if previous is None or len(rows) >= len(previous["rows"]):
            entries[code] = entry
            atomic_write(CHECKPOINT, "".join(
                json.dumps(item, ensure_ascii=False) + "\n" for item in entries.values()
            ))
        LOG.info(report_course(code, entry)[1])

    def save_control(details):
        nonlocal control
        control = details
        LOG.info(details)

    try:
        from playwright.sync_api import TimeoutError as PWTimeout, sync_playwright

        with sync_playwright() as pw:
            browser = pw.chromium.launch(channel=args.channel)
            context = browser.new_context(service_workers="block")
            page = context.new_page()
            guard = BrowserGuard()
            page.on("response", guard.observe_response)
            context.route("**/*", guard.route)
            context.route_web_socket("**/*", lambda ws: ws.close())
            LOG.info("Загрузка %s/robots.txt перед открытием курсов.", BASE)
            response = guard.goto(page, f"{BASE}/robots.txt")
            guard.check(page)
            if "text/plain" not in response.headers.get("content-type", ""):
                raise StopCollection("robots.txt получен с неожиданным Content-Type.")
            ROBOTS.write_bytes(response.body())
            found = re.search(r"^\s*Disallow:\s*/api/\s*(?:#.*)?$",
                              ROBOTS.read_text(encoding="utf-8-sig"), re.M | re.I)
            robots_status = f"Disallow: /api/ найден в robots_txt_copy: {'да' if found else 'нет'}"
            LOG.info(robots_status)
            visited = False
            for code in (*COURSES, CONTROL):
                if code in entries and report_course(code, entries[code])[0]:
                    continue
                if visited:
                    page.wait_for_timeout(3000)
                guard.check()
                capture(page, guard, code, save_control if code == CONTROL else save, PWTimeout)
                visited = True
            browser.close()
    except (StopCollection, ImportError) as exc:
        run_reason = str(exc)
        LOG.error("Сбор остановлен. %s", run_reason)
    except Exception as exc:
        run_reason = f"Ошибка запуска или сбора ({type(exc).__name__})."
        LOG.error(run_reason)
    finally:
        if not CHECKPOINT.exists():
            atomic_write(CHECKPOINT, "")
        csv_path = HOME_DIR / "pz8_full_reviews.csv"
        with csv_path.open("w", encoding="utf-8-sig", newline="") as output:
            writer = csv.DictWriter(output, fieldnames=FIELDS)
            writer.writeheader()
            for code in COURSES:
                if code in entries:
                    writer.writerows(entries[code]["rows"])
        lines = [robots_status, run_reason, control]
        for code in COURSES:
            line = (report_course(code, entries[code])[1] if code in entries else
                    f"{code}: 0/н/д (неполный), страница курса не обработана.")
            LOG.info(line)
            lines.append(line)
        atomic_write(HOME_DIR / "pz8_stats.txt", "\n".join(lines) + "\n")
    return 0 if all(code in entries and report_course(code, entries[code])[0]
                    for code in COURSES) and "пройдена" in control and run_reason == "Обход завершён." else 1


if __name__ == "__main__":
    raise SystemExit(main())
