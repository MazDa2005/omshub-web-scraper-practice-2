#!/usr/bin/env python3
"""
ПЗ7: пассивная техническая разведка учебного домена + автосборка отчёта в Word.
Этапы: WHOIS -> DNS (A/AAAA/MX/NS/TXT, PTR, DMARC) -> TLS-сертификат -> Certificate Transparency
       -> RDAP по IP -> пассивный индекс (Shodan, опционально) -> pz7_report.docx
Активного сканирования портов и перебора поддоменов в скрипте нет.
"""
import json, os, re, socket, ssl, subprocess, sys, time
from datetime import datetime

# ====================== НАСТРОЙКИ (меняй только здесь) ======================
TARGET_DOMAIN = "badssl.com"
TARGET_CATEGORY = "b"   # a - свой домен, b - учебная площадка, c - домен из легенды ПЗ1-6
TARGET_JUSTIFICATION = (
    "badssl.com - публичный тестовый ресурс с открытым исходным кодом "
    "(github.com/chromium/badssl.com), созданный для проверки поведения TLS-клиентов; "
    "подключение клиентов к нему является его прямым назначением. Это не домен компании, "
    "СМИ или госоргана. В работе использованы только пассивные методы.")
CONFIRM_TARGET_IS_ALLOWED = True   # оставь True, только если сама проверила цель по разделу 4
STUDENT_NAME = "Фамилия Имя Отчество"   # <-- впиши себя
STUDENT_GROUP = "БСБО-51-24"
TEACHER = "Шейкин В.В."
YEAR = "2026"
PUBLIC_RESOLVERS = ["1.1.1.1", "8.8.8.8"]
RESOLVE_CT_NAMES = False      # обычный DNS-запрос к найденным в CT именам (не к серверу цели напрямую)
CT_RESOLVE_LIMIT = 40
SHODAN_API_KEY = ""   # необязательно
OUT_JSON = "pz7_results.json"
OUT_DOCX = "pz7_report.docx"
OUT_DNS_CHECK = "dns_google.json"
# ============================================================================

MASK_RE = re.compile(r"redact|privacy|proxy|withheld|protected|not disclosed|whoisguard|"
                     r"contact privacy|gdpr|statutory masking", re.I)
EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+")
SKIP_WHOIS_KEYS = {"text", "raw"}


def check_gate():
    if TARGET_DOMAIN == "CHANGE_ME" or not CONFIRM_TARGET_IS_ALLOWED:
        sys.exit("Остановка: проверь цель по разделу 4 задания и поставь CONFIRM_TARGET_IS_ALLOWED = True.")
    if TARGET_CATEGORY not in ("a", "b", "c"):
        sys.exit("TARGET_CATEGORY должна быть 'a', 'b' или 'c'.")


def get_resolver():
    import dns.resolver
    r = dns.resolver.Resolver(configure=False)
    r.nameservers = PUBLIC_RESOLVERS
    r.lifetime = 8
    return r


# ---------------------------- Этап 2: WHOIS ---------------------------------
def whois_recon(domain):
    result = {"method": None, "visible": {}, "masked": {}, "absent": [], "error": None,
              "scrubbed_items": 0}
    data = None
    try:
        import whois
        data = dict(whois.whois(domain))
        result["method"] = "python-whois (WHOIS, порт 43)"
    except Exception as e:
        result["error"] = f"python-whois: {type(e).__name__}"
        try:
            out = subprocess.run(["whois", domain], capture_output=True, text=True, timeout=30).stdout
            data = {}
            for line in out.splitlines():
                if ":" in line:
                    k, v = line.split(":", 1)
                    if v.strip():
                        data.setdefault(k.strip().lower().replace(" ", "_"), v.strip())
            if data:
                result["method"] = "системная утилита whois"
        except Exception as e2:
            result["error"] += f" | whois: {e2}"
    if not data:
        try:
            import requests
            response = requests.get(f"https://rdap.verisign.com/com/v1/domain/{domain}", timeout=20)
            response.raise_for_status()
            j = response.json()
            data = {"domain_name": j.get("ldhName"), "status": j.get("status"),
                    "name_servers": [n.get("ldhName") for n in j.get("nameservers", [])]}
            for ev in j.get("events", []):
                data[ev.get("eventAction")] = ev.get("eventDate")
            for ent in j.get("entities", []):
                if "registrar" in ent.get("roles", []):
                    for row in (ent.get("vcardArray") or [None, []])[1]:
                        if row[0] == "fn":
                            data["registrar"] = row[3]
                data["entity_" + ",".join(ent.get("roles", []))] = json.dumps(
                    ent.get("vcardArray", ""), ensure_ascii=False)
            result["method"] = "RDAP Verisign, запасной канал вместо WHOIS"
        except Exception as e3:
            result["error"] = (result["error"] or "") + f" | rdap: {e3}"
            return result
    for k, v in data.items():
        if k in SKIP_WHOIS_KEYS:
            continue
        if v in (None, "", [], {}):
            result["absent"].append(k)
            continue
        s = json.dumps(v, ensure_ascii=False, default=str)
        public_fields = {
            "domain_name", "registrar", "registrar_iana_id", "creation_date",
            "expiration_date", "updated_date", "name_servers", "status",
            "dnssec", "registration", "expiration", "last changed",
            "last update of RDAP database",
        }
        if k not in public_fields:
            if MASK_RE.search(s):
                result["masked"][k] = "Значение замаскировано источником"
            else:
                result["scrubbed_items"] += 1
            continue
        if MASK_RE.search(s):
            result["masked"][k] = "Значение замаскировано источником"
            continue
        if "phone" in k or "fax" in k:
            result["visible"][k] = "[телефон удалён при анонимизации]"
            result["scrubbed_items"] += 1
            continue
        n = len(EMAIL_RE.findall(s))
        if n:
            s = EMAIL_RE.sub("[email удалён при анонимизации]", s)
            result["scrubbed_items"] += n
        result["visible"][k] = json.loads(s)
    return result


# ---------------------------- Этап 3: DNS -----------------------------------
def dns_recon(domain):
    import dns.resolver, dns.exception, dns.reversename
    res = get_resolver()
    out = {}
    for rtype in ("A", "AAAA", "MX", "NS", "TXT"):
        out[rtype] = query(res, domain, rtype)
    out["DMARC"] = query(res, "_dmarc." + domain, "TXT")
    ptr = {}
    for ip in out["A"]["records"]:
        try:
            ans = res.resolve(dns.reversename.from_address(ip), "PTR")
            ptr[ip] = sorted(r.to_text() for r in ans)
        except Exception:
            ptr[ip] = []
    out["PTR"] = ptr
    return out


def query(res, name, rtype):
    import dns.resolver, dns.exception
    try:
        ans = res.resolve(name, rtype)
        return {"status": "ok", "records": sorted(r.to_text() for r in ans)}
    except dns.resolver.NoAnswer:
        return {"status": "записи этого типа нет", "records": []}
    except dns.resolver.NXDOMAIN:
        return {"status": "имя не существует (NXDOMAIN)", "records": []}
    except dns.resolver.NoNameservers:
        return {"status": "серверы имён не ответили", "records": []}
    except dns.exception.Timeout:
        return {"status": "таймаут", "records": []}
    except Exception as e:
        return {"status": f"ошибка: {e}", "records": []}


def crosscheck_dns(domain, ips=()):
    import requests
    import dns.reversename

    queries = {kind: (domain, kind) for kind in ("A", "AAAA", "MX", "NS", "TXT")}
    queries["DMARC"] = ("_dmarc." + domain, "TXT")
    for ip in ips:
        queries["PTR " + ip] = (str(dns.reversename.from_address(ip)), "PTR")

    results = {}
    for key, (name, record_type) in queries.items():
        try:
            response = requests.get(
                "https://dns.google/resolve",
                params={"name": name, "type": record_type},
                timeout=10,
            )
            response.raise_for_status()
            results[key] = response.json()
        except (requests.RequestException, ValueError) as error:
            results[key] = {"error": str(error)}
    return results


def classify_txt(records):
    out = []
    for r in records:
        t = r.strip('"').lower()
        if t.startswith("v=spf1"):
            out.append(("SPF (политика отправителей почты)", r))
        elif t.startswith("v=dkim1"):
            out.append(("DKIM", r))
        elif "verification" in t or t.startswith("ms=") or "site-verification" in t:
            out.append(("подтверждение владения доменом у стороннего сервиса", r))
        else:
            out.append(("прочее", r))
    return out


# ---------------------------- Этап 4a: TLS ----------------------------------
def tls_recon(domain, port=443):
    from cryptography import x509
    from cryptography.x509.oid import NameOID

    def fetch(verify):
        ctx = ssl.create_default_context()
        if not verify:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((domain, port), timeout=10) as s:
            with ctx.wrap_socket(s, server_hostname=domain) as t:
                return t.getpeercert(binary_form=True), t.version(), t.cipher()[0]

    info = {"chain_verified": True, "error": None}
    try:
        der, proto, cipher = fetch(True)
    except ssl.SSLCertVerificationError as e:
        info["chain_verified"], info["error"] = False, f"проверка цепочки не пройдена: {e}"
        try:
            der, proto, cipher = fetch(False)
        except Exception as e2:
            info["error"] += f" | {e2}"
            return info
    except Exception as e:
        info["error"] = f"TLS-соединение не удалось: {e}"
        return info
    cert = x509.load_der_x509_certificate(der)
    nb = getattr(cert, "not_valid_before_utc", None) or cert.not_valid_before
    na = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName) \
                  .value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        san = []

    def attr(name, oid):
        v = name.get_attributes_for_oid(oid)
        return v[0].value if v else None

    info.update({"tls_version": proto, "cipher": cipher,
                 "subject": cert.subject.rfc4514_string(),
                 "subject_org": attr(cert.subject, NameOID.ORGANIZATION_NAME),
                 "issuer": cert.issuer.rfc4514_string(),
                 "issuer_org": attr(cert.issuer, NameOID.ORGANIZATION_NAME),
                 "not_before": str(nb), "not_after": str(na),
                 "serial": hex(cert.serial_number), "san": sorted(san)})
    return info


# ---------------------------- Этап 4b: CT-логи ------------------------------
def ct_recon(domain):
    import requests
    out = {"source": "crt.sh", "certs_found": 0, "names": [], "issuers": [], "error": None}
    for attempt in range(3):
        try:
            r = requests.get("https://crt.sh/", params={"q": f"%.{domain}", "output": "json"},
                             timeout=60, headers={"User-Agent": "pz7-student-passive-recon"})
            r.raise_for_status()
            rows = r.json()
            names, issuers = set(), set()
            for row in rows:
                for n in row.get("name_value", "").split("\n"):
                    n = n.strip().lower().lstrip("*.")
                    if n == domain.lower() or n.endswith("." + domain.lower()):
                        names.add(n)
                issuers.add(row.get("issuer_name", ""))
            out.update(certs_found=len(rows), names=sorted(names), issuers=sorted(issuers), error=None)
            return out
        except Exception as e:
            out["error"] = str(e)
            time.sleep(5 * (attempt + 1))
    return out


def resolve_names(names, limit):
    res = get_resolver()
    res.lifetime = 5
    result = {}
    for n in names[:limit]:
        try:
            result[n] = sorted(r.to_text() for r in res.resolve(n, "A"))
        except Exception:
            result[n] = []
    return result


# ---------------------------- RDAP по IP + индекс устройств -----------------
def ip_rdap(ips):
    import requests
    out = {}
    for ip in ips[:3]:
        try:
            j = requests.get(f"https://rdap.org/ip/{ip}", timeout=20).json()
            out[ip] = {"name": j.get("name"), "country": j.get("country"), "handle": j.get("handle"),
                       "range": f"{j.get('startAddress')} - {j.get('endAddress')}"}
        except Exception as e:
            out[ip] = {"error": str(e)}
    return out


def shodan_lookup(ips):
    if not SHODAN_API_KEY:
        return {"used": False}
    import requests
    out = {"used": True, "hosts": {}}
    for ip in ips:
        try:
            r = requests.get(f"https://api.shodan.io/shodan/host/{ip}",
                             params={"key": SHODAN_API_KEY}, timeout=30)
            if r.status_code != 200:
                out["hosts"][ip] = {"error": f"HTTP {r.status_code}"}
                continue
            j = r.json()
            out["hosts"][ip] = {
                "org": j.get("org"), "asn": j.get("asn"), "country": j.get("country_name"),
                "hostnames": j.get("hostnames"), "last_update": j.get("last_update"),
                "ports": j.get("ports"),
                "services": [{"port": x.get("port"), "product": x.get("product"),
                              "version": x.get("version")} for x in j.get("data", [])]}
        except Exception as e:
            out["hosts"][ip] = {"error": str(e)}
    return out


# ============================ Сборка отчёта Word ============================
def first(v):
    return v[0] if isinstance(v, list) and v else v


def fmt(v):
    return "; ".join(str(x) for x in v) if isinstance(v, list) else str(v)


def build_docx(d, path):
    from docx import Document
    from docx.shared import Pt, Mm, RGBColor
    from docx.enum.text import WD_ALIGN_PARAGRAPH
    from docx.oxml.ns import qn
    from docx.oxml import OxmlElement

    doc = Document()
    sec = doc.sections[0]
    sec.left_margin, sec.right_margin = Mm(30), Mm(15)
    sec.top_margin = sec.bottom_margin = Mm(20)

    st = doc.styles["Normal"]
    st.font.name, st.font.size = "Times New Roman", Pt(14)
    st.element.rPr.rFonts.set(qn("w:eastAsia"), "Times New Roman")
    st.paragraph_format.line_spacing = 1.5
    st.paragraph_format.first_line_indent = Mm(12.5)
    st.paragraph_format.space_after = Pt(0)
    st.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
    for name in ("Heading 1", "Heading 2"):
        h = doc.styles[name]
        h.font.name, h.font.size, h.font.bold = "Times New Roman", Pt(14), True
        h.font.color.rgb = RGBColor(0, 0, 0)
        rf = h.element.rPr.rFonts
        for a in ("w:asciiTheme", "w:hAnsiTheme", "w:eastAsiaTheme", "w:cstheme"):
            rf.attrib.pop(qn(a), None)
        rf.set(qn("w:ascii"), "Times New Roman")
        rf.set(qn("w:hAnsi"), "Times New Roman")
        rf.set(qn("w:eastAsia"), "Times New Roman")
        h.paragraph_format.first_line_indent = Mm(0)
        h.paragraph_format.space_before = Pt(12)
        h.paragraph_format.space_after = Pt(6)
        h.paragraph_format.keep_with_next = True

    fp = sec.footer.paragraphs[0]
    fp.alignment = WD_ALIGN_PARAGRAPH.CENTER
    fld = OxmlElement("w:fldSimple")
    fld.set(qn("w:instr"), "PAGE")
    fp._p.append(fld)

    def P(text, bold=False, align=None, indent=True, size=None, italic=False):
        p = doc.add_paragraph()
        r = p.add_run(text)
        r.bold, r.italic = bold, italic
        if size:
            r.font.size = Pt(size)
        if align == "c":
            p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        elif align == "l":
            p.alignment = WD_ALIGN_PARAGRAPH.LEFT
        if not indent:
            p.paragraph_format.first_line_indent = Mm(0)
        return p

    def H1(t):
        doc.add_heading(t, level=1)

    def H2(t):
        doc.add_heading(t, level=2)

    tcount = [0]

    def T(caption, header, rows):
        tcount[0] += 1
        P(f"Таблица {tcount[0]} – {caption}", indent=False, align="l")
        t = doc.add_table(rows=1, cols=len(header))
        t.style = "Table Grid"
        for i, h in enumerate(header):
            c = t.rows[0].cells[i]
            c.text = ""
            r = c.paragraphs[0].add_run(h)
            r.bold, r.font.size = True, Pt(12)
        for row in rows:
            cells = t.add_row().cells
            for i, v in enumerate(row):
                cells[i].text = ""
                cells[i].paragraphs[0].add_run(str(v)).font.size = Pt(12)
        for row in t.rows:
            for c in row.cells:
                for p in c.paragraphs:
                    p.paragraph_format.first_line_indent = Mm(0)
                    p.paragraph_format.line_spacing = 1.0
                    p.alignment = WD_ALIGN_PARAGRAPH.LEFT
        doc.add_paragraph()

    target, w, dn, tls, ct = d["target"], d["whois"], d["dns"], d["tls"], d["ct"]
    ips = dn["A"]["records"]

    # ---- титульный лист ----
    for line in ["МИНИСТЕРСТВО НАУКИ И ВЫСШЕГО ОБРАЗОВАНИЯ РОССИЙСКОЙ ФЕДЕРАЦИИ",
                 "федеральное государственное бюджетное образовательное учреждение высшего образования",
                 "«МИРЭА – Российский технологический университет»", "РТУ МИРЭА",
                 "Институт информационных технологий"]:
        P(line, bold=True, align="c", indent=False, size=12)
    for _ in range(5):
        P("", indent=False)
    P("ОТЧЁТ", bold=True, align="c", indent=False)
    P("по практическому занятию №7", bold=True, align="c", indent=False)
    P("Пассивная техническая разведка учебного домена", align="c", indent=False)
    P("по дисциплине «Сбор первичных данных цифрового следа»", align="c", indent=False)
    for _ in range(4):
        P("", indent=False)
    P(f"Выполнил: студент группы {STUDENT_GROUP}", align="l", indent=False)
    P(STUDENT_NAME, align="l", indent=False)
    P(f"Проверил: {TEACHER}", align="l", indent=False)
    for _ in range(4):
        P("", indent=False)
    P(f"Москва {YEAR}", align="c", indent=False)
    doc.add_page_break()

    # ---- цель ----
    H1("Цель работы")
    P("Освоить методы пассивной технической разведки доменной инфраструктуры (WHOIS, DNS, "
      "сертификаты SSL/TLS, логи Certificate Transparency, пассивные индексы устройств) и "
      "провести границу между допустимым пассивным сбором данных и юридически рискованным "
      "активным сканированием. Все методы применены к учебному ресурсу, допустимость которого "
      "обоснована в разделе 1.")

    # ---- 1 ----
    H1("1. Выбранная и обоснованная допустимая цель")
    T("Допустимая цель исследования", ["Параметр", "Значение"], [
        ("Домен", target),
        ("Категория по правовому шлюзу", f"({d['category']}) домен, предоставленный учебной/тренировочной площадкой"
         if d["category"] == "b" else f"({d['category']})"),
        ("Обоснование", d["justification"]),
        ("Дата и время выполнения", d["run_at"]),
        ("Метод", "только пассивная разведка")])
    P("Другие домены (сайты компаний, СМИ, госорганов, университетов) в работе не затрагивались. "
      "Цель проверена до начала выполнения.")

    # ---- 2 ----
    H1("2. Результаты WHOIS-анализа")
    P(f"Источник данных: {w.get('method') or 'получить не удалось'}."
      + (f" Замечания при получении: {w['error']}." if w.get("error") and w.get("method") else ""))
    rows = [(k, fmt(v), "видимое") for k, v in w["visible"].items()]
    rows += [(k, fmt(v), "маскированное") for k, v in w["masked"].items()]
    if rows:
        T("Поля WHOIS-записи", ["Поле", "Значение", "Статус"], rows)
    if w["absent"]:
        P("Поля, пустые или отсутствующие в ответе: " + ", ".join(w["absent"]) + ".")
    if w["scrubbed_items"]:
        P(f"При подготовке отчёта анонимизировано контактных данных: {w['scrubbed_items']} "
          "(адреса электронной почты и телефоны), так как персональные данные в отчёт не включаются.")
    P("Критическая оценка. В прошлом WHOIS напрямую показывал имя, почту и телефон регистранта и был "
      "простым способом найти владельца домена. Сегодня большинство регистраторов по умолчанию "
      "маскируют данные регистранта или подставляют адрес прокси-сервиса приватности, поэтому "
      "открытый WHOIS не гарантирует, что владелец будет виден (лекция 7, блок 2). Как "
      f"самостоятельный OSINT-сигнал о владельце WHOIS стал слабее: в данной записи маскированных "
      f"полей – {len(w['masked'])}, видимых – {len(w['visible'])}. При этом относительно надёжными "
      "остаются регистратор, даты создания и окончания регистрации и серверы имён: они нужны для "
      "работы домена и видны почти всегда. Совпадение дат и NS у разных доменов – сильная "
      "зацепка для их связывания, поэтому WHOIS следует комбинировать с DNS и сертификатами, а "
      "не использовать отдельно.")

    # ---- 3 ----
    H1("3. Результаты DNS-разведки")
    P("Записи получены программно скриптом pz7_full.py (приложение А, функции dns_recon и query) "
      f"через публичные резолверы {', '.join(PUBLIC_RESOLVERS)}. Для каждого типа обрабатываются "
      "ситуации «записи нет», NXDOMAIN, недоступность серверов имён и таймаут. Домен цели вынесен "
      "в начало скрипта.")
    T("DNS-записи домена " + target, ["Тип", "Статус", "Записи"],
      [(t, dn[t]["status"], "\n".join(dn[t]["records"]) or "–") for t in ("A", "AAAA", "MX", "NS", "TXT")])
    if dn["TXT"]["records"]:
        T("Интерпретация TXT-записей", ["Назначение", "Запись"],
          [(a, b) for a, b in classify_txt(dn["TXT"]["records"])])
    P(f"Политика DMARC (_dmarc.{target}): "
      + (", ".join(dn["DMARC"]["records"]) if dn["DMARC"]["records"] else f"{dn['DMARC']['status']}") + ".")
    if dn["PTR"]:
        P("Обратное разрешение (PTR): " + "; ".join(f"{ip} → {', '.join(v) or 'нет записи'}"
                                                    for ip, v in dn["PTR"].items()) + ".")

    # ---- 4 ----
    H1("4. Анализ сертификата SSL/TLS и логов Certificate Transparency")
    H2("4.1. Сертификат сервера")
    if "subject" in tls:
        P("Сертификат получен штатным клиентским TLS-соединением (порт 443, SNI), эквивалентным обычному "
          "визиту в браузере, и разобран библиотекой cryptography.")
        T("Параметры сертификата", ["Параметр", "Значение"], [
            ("Subject", tls["subject"]), ("Issuer", tls["issuer"]),
            ("Организация-издатель", tls.get("issuer_org") or "не указана"),
            ("Организация в subject", tls.get("subject_org") or "не указана"),
            ("Действителен с", tls["not_before"]), ("Действителен по", tls["not_after"]),
            ("SAN", ", ".join(tls["san"]) or "–"),
            ("Версия TLS / шифр", f"{tls['tls_version']} / {tls['cipher']}"),
            ("Цепочка доверена системой", "да" if tls["chain_verified"] else "нет")])
        if not tls["chain_verified"]:
            P(f"Проверка цепочки не прошла: {tls['error']}. Для тестового ресурса это допустимо, но в "
              "реальном расследовании такое наблюдение было бы отдельным сигналом.")
    else:
        P(f"Получить сертификат не удалось: {tls.get('error')}.")
    H2("4.2. Логи Certificate Transparency")
    if ct["error"] and not ct["names"]:
        P(f"Запрос к crt.sh завершился ошибкой: {ct['error']}. Запрос можно повторить позднее.")
    else:
        iss = sorted({m.group(1) for s in ct["issuers"] for m in [re.search(r"O=([^,]+)", s)] if m})
        P(f"В публичных журналах CT (интерфейс crt.sh) по шаблону %.{target} найдено записей о "
          f"сертификатах: {ct['certs_found']}; уникальных имён: {len(ct['names'])}. "
          f"Издатели (организации): {', '.join(iss) or 'не определены'}.")
        known = {target, "www." + target} | set(tls.get("san", []))
        new = [n for n in ct["names"] if n not in known]
        P(f"Имена, не очевидные из DNS-записей этапа 3 и SAN текущего сертификата: {len(new)}.")
        shown = ct["names"][:CT_RESOLVE_LIMIT]
        T("Имена из логов CT (с разрешением в A-запись обычным DNS-запросом)", ["Имя", "A-записи"],
          [(n, ", ".join(d["ct_resolved"].get(n, [])) or "не разрешается / не проверялось") for n in shown])
        if len(ct["names"]) > len(shown):
            P(f"Показано {len(shown)} из {len(ct['names'])} имён; полный список – в файле {OUT_JSON}.")
        P("Прямых запросов к найденным поддоменам не выполнялось: только чтение журнала CT и обычное "
          "DNS-разрешение через публичные резолверы.")

    # ---- 5 ----
    H1("5. Методология запроса к Shodan/Censys-подобному индексу")
    sh = d["shodan"]
    if sh.get("used"):
        P("Выполнены запросы к API Shodan по IP-адресам из A-записей (чтение готового индекса).")
        T("Данные индекса", ["IP", "Организация / ASN / страна", "Порты", "Дата обновления индекса"],
          [(ip, f"{v.get('org')} / {v.get('asn')} / {v.get('country')}", v.get("ports"), v.get("last_update"))
           if "error" not in v else (ip, v["error"], "", "") for ip, v in sh["hosts"].items()])
    else:
        ip_txt = ips[0] if ips else "<IP из A-записи>"
        P("Доступа к платному аккаунту нет, поэтому методология описана (по условию этапа 5 засчитывается "
          "наравне с выполнением).")
        P(f"Запросы: в Shodan – hostname:{target} и ip:{ip_txt}; в Censys – поиск по имени {target} "
          f"(dns.names) и по IP {ip_txt}. Запрос уходит только в готовую базу оператора индекса, "
          "к самой цели обращений нет.")
        P("Ожидаемая структура ответа: список открытых портов и протоколов; баннеры и заявленные версии "
          "сервисов; организация, ASN, страна и город; список hostnames; данные TLS-сертификата; "
          "дата последнего сканирования индексом.")
        P("Вклад в профиль: показал бы, какие сетевые сервисы уже видны извне. Данные нужно "
          "проверять по дате последнего сканирования, так как запись индекса может устареть и не "
          "отражать текущее состояние (лекция 7, блок 7, «менее надёжные сигналы»).")
    if d["ip_rdap"]:
        P("Дополнительно (чтение открытой базы региональных реестров через RDAP): "
          + "; ".join(f"{ip} – сеть {v.get('name')}, страна {v.get('country')}, диапазон {v.get('range')}"
                      if "error" not in v else f"{ip} – {v['error']}" for ip, v in d["ip_rdap"].items()) + ".")

    # ---- 6 ----
    H1("6. Итоговый технический профиль")
    reg = first(w["visible"].get("registrar"))
    cr = first(w["visible"].get("creation_date") or w["visible"].get("registration"))
    ex = first(w["visible"].get("expiration_date") or w["visible"].get("expiration"))
    parts = []
    s1 = f"Домен {target} "
    s1 += f"зарегистрирован через регистратора {reg}" if reg else "зарегистрирован через регистратора, имя которого в полученной записи не определено"
    if cr:
        s1 += f"; дата создания – {cr}"
    if ex:
        s1 += f"; срок регистрации истекает {ex}"
    parts.append(s1 + ".")
    if w["masked"]:
        parts.append("Данные регистранта маскированы (поля: " + ", ".join(w["masked"]) + "), поэтому "
                     "установить владельца по WHOIS нельзя; это ограничение метода, а не вывод об "
                     "отсутствии владельца.")
    else:
        parts.append("Среди полученных полей нет явно маскированных, но персональные контакты в "
                     "отчёт не включены.")
    ns = dn["NS"]["records"]
    parts.append("DNS-инфраструктура: серверы имён – " + (", ".join(ns) if ns else "получить не удалось")
                 + "; адреса A – " + (", ".join(ips) if ips else "не найдены") + ".")
    if dn["MX"]["records"]:
        parts.append("Домен принимает почту через " + ", ".join(dn["MX"]["records"]) + ".")
    else:
        parts.append("MX-записей нет. Гипотеза: домен не используется для приёма почты (требует проверки).")
    spf = [r for r in dn["TXT"]["records"] if r.strip('"').lower().startswith("v=spf1")]
    parts.append("SPF-политика " + ("задана." if spf else "не обнаружена."))
    if d["ip_rdap"]:
        v = next(iter(d["ip_rdap"].values()))
        if "error" not in v:
            parts.append(f"IP-адрес размещён в сети {v.get('name')} (страна {v.get('country')}).")
    if "subject" in tls:
        parts.append(f"Подлинность сайта подтверждена сертификатом, выданным {tls.get('issuer_org') or tls['issuer']}, "
                     f"со сроком действия {tls['not_before'][:10]} – {tls['not_after'][:10]}; в SAN указано "
                     f"имён: {len(tls['san'])}.")
    elif tls.get("error"):
        parts.append("Сертификат получить не удалось (" + tls["error"] + ").")
    if ct["names"]:
        parts.append(f"Логи CT показывают {len(ct['names'])} уникальных имён в домене, что позволяет оценить "
                     "структуру поддоменов без обращения к серверам цели.")
    parts.append("Индекс устройств использован в описательной форме."
                 if not sh.get("used") else "Данные индекса устройств дополняют профиль списком видимых сервисов.")
    P(" ".join(parts))
    P("Надёжность сигналов. Более надёжны регистратор, даты и серверы имён, DNS-записи и данные "
      "сертификата. Менее надёжны маскированные поля WHOIS и данные индекса без проверки даты "
      "последнего сканирования. Сильный профиль строится как комбинация нескольких слабых сигналов, "
      "а не одного решающего источника. Вывод о владельце ресурса в рамках работы не делается: "
      "исследовался заведомо тестовый ресурс.")

    # ---- 7 ----
    H1("7. Рефлексия passive vs active и правовая оценка")
    T("Классификация выполненных действий", ["Действие", "Класс", "Обоснование"], [
        ("WHOIS-запрос", "passive", "чтение регистрационной базы у регистратора/реестра; запросов к серверам цели нет"),
        ("DNS-запросы A/AAAA/MX/NS/TXT, PTR, DMARC", "passive",
         "запросы к публичным резолверам, читаются публично опубликованные записи"),
        ("TLS-рукопожатие на порт 443", "passive (в рамках занятия)",
         "штатное клиентское соединение, эквивалентное визиту в браузере; другие порты и сервисы не трогались"),
        ("Запрос к crt.sh (CT)", "passive", "обращение к публичному журналу, а не к цели"),
        ("Запросы RDAP по IP", "passive", "чтение открытой базы региональных реестров"),
        ("Запрос к индексу устройств", "passive", "чтение заранее собранного индекса; к цели обращений нет")])
    P("Активные действия, которые сознательно не выполнялись: сканирование портов и сервисов (например, "
      "nmap); попытки подключения к нестандартным сервисам; перебор (brute-force) поддоменов прямыми "
      "запросами к серверам цели; проверка уязвимостей; любые попытки получить доступ к системе. "
      "Причина: правовой шлюз практики (раздел 4 задания) ограничивает работу исключительно пассивной "
      "разведкой, а несанкционированное сканирование чужих систем может квалифицироваться как "
      "противоправное действие по законодательству ряда стран независимо от намерений исследователя. "
      "Даже при учебном характере цели граница пассивного и активного соблюдена, так как "
      "разрешение на активные методы документально не подтверждено.")
    P("Правовая оценка. Цель относится к категории (" + d["category"] + ") правового шлюза; все выполненные "
      "шаги отнесены к пассивным и обоснованы выше; персональные данные третьих лиц в отчёт не включены.")

    H1("Вывод")
    P("В ходе работы проведена последовательная пассивная техническая разведка домена " + target +
      ": проанализирована WHOIS-запись с учётом приватизации данных, программно получены DNS-записи, "
      "разобран сертификат TLS, изучены логи Certificate Transparency, описана методология запроса к "
      "пассивному индексу устройств и собран связный технический профиль. Показано, что WHOIS как "
      "самостоятельный источник о владельце ослаб, но регистратор, даты и серверы имён остаются "
      "надёжными, а DNS и CT-логи дают устойчивую карту инфраструктуры без обращений к самой цели. "
      "Активные методы не применялись, граница пассивной и активной разведки соблюдена.")

    H1("Этический чек-лист перед сдачей")
    T("Чек-лист", ["Пункт", "Статус"], [
        ("Цель проверена, категория явно указана в отчёте", "выполнено"),
        ("Активное сканирование портов/сервисов не выполнялось", "выполнено"),
        ("Все действия обоснованы как пассивные (раздел 7)", "выполнено"),
        ("Персональные данные третьих лиц отсутствуют или анонимизированы",
         f"выполнено (анонимизировано элементов: {w['scrubbed_items']})"),
        ("Домен цели вынесен в начало скрипта", "выполнено"),
        ("Рефлексия passive vs active содержит конкретные примеры", "выполнено"),
        ("Сомнения в допустимости цели", "при сомнениях цель согласуется с преподавателем до выполнения")])

    doc.add_page_break()
    H1("Приложение А. Исходный код pz7_full.py")
    try:
        code = open(__file__, encoding="utf-8").read()
    except Exception:
        code = "# исходный код недоступен для встраивания, см. приложенный файл pz7_full.py"
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.LEFT
    p.paragraph_format.first_line_indent = Mm(0)
    p.paragraph_format.line_spacing = 1.0
    r = p.add_run(code.replace("\t", "    "))
    r.font.name, r.font.size = "Courier New", Pt(8)
    r._element.rPr.rFonts.set(qn("w:eastAsia"), "Courier New")
    doc.save(path)


def main():
    check_gate()
    d = TARGET_DOMAIN.strip().lower()
    data = {"target": d, "category": TARGET_CATEGORY, "justification": TARGET_JUSTIFICATION,
            "run_at": datetime.now().strftime("%d.%m.%Y %H:%M")}
    print("[1/6] WHOIS...");   data["whois"] = whois_recon(d)
    print("[2/6] DNS...");     data["dns"] = dns_recon(d)
    with open(OUT_DNS_CHECK, "w", encoding="utf-8") as file:
        json.dump(crosscheck_dns(d, data["dns"]["A"]["records"]), file, ensure_ascii=False, indent=2)
    print("[3/6] TLS...");     data["tls"] = tls_recon(d)
    print("[4/6] CT-логи..."); data["ct"] = ct_recon(d)
    data["ct_resolved"] = resolve_names(data["ct"]["names"], CT_RESOLVE_LIMIT) if RESOLVE_CT_NAMES else {}
    ips = data["dns"]["A"]["records"]
    print("[5/6] RDAP по IP / индекс устройств...")
    data["ip_rdap"] = ip_rdap(ips)
    data["shodan"] = shodan_lookup(ips)
    with open(OUT_JSON, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2, default=str)
    print("[6/6] Сборка отчёта Word...")
    build_docx(data, OUT_DOCX)
    print(f"Готово: {OUT_DOCX} и {OUT_JSON}")


if __name__ == "__main__":
    main()