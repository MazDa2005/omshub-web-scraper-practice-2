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
TARGET_DOMAIN = "demo.testfire.net"
WHOIS_DOMAIN = "testfire.net"
TARGET_CATEGORY = "b"
TARGET_JUSTIFICATION = (
    "HCLSoftware прямо указывает demo.testfire.net как демонстрационную цель "
    "в учебном руководстве AppScan. Практика ограничена опубликованными "
    "данными и штатным TLS-подключением."
)
CONFIRM_TARGET_IS_ALLOWED = True   # оставь True, только если сама проверила цель по разделу 4
STUDENT_NAME = "Мазунина Д. А."   # <-- впиши себя
STUDENT_GROUP = "БСБО-51-24"
TEACHER = "Шейкин В.В."
YEAR = "2026"
PUBLIC_RESOLVERS = ["1.1.1.1", "8.8.8.8"]
RESOLVE_CT_NAMES = False      # обычный DNS-запрос к найденным в CT именам (не к серверу цели напрямую)
CT_RESOLVE_LIMIT = 40
SHODAN_API_KEY = ""   # необязательно
OUT_JSON = "pz7_results.json"
OUT_DOCX = "Отчет_ПЗ7_Testfire.docx"
OUT_DNS_CHECK = "dns_google.json"
OUT_DNS_APEX = "dns_google_apex.json"
HCL_TUTORIAL = "https://help.hcl-software.com/appscan/Standard/10.10.0/c_Tutorial030.html"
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
            response = requests.get(f"https://rdap.verisign.com/net/v1/domain/{domain}", timeout=20)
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
        P(f"Таблица {tcount[0]} — {caption}", indent=False, align="l")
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
        ("HCL AppScan Standard", HCL_TUTORIAL),
        ("HCL AppScan 360 — примеры", "https://help.hcl-software.com/appscan/360/1.4.0/appseccloud_results_samplescans.html"),
        ("Каталог OWASP VWAD — AltoroJ", "https://vwad.owasp.org/app/testfire-altoroj/"),
        ("Регистрационный домен", d["whois_domain"]),
        ("Дата и время выполнения", d["run_at"] + " (МСК)"),
        ("Метод", "только пассивная разведка")])
    P("Другие домены (сайты компаний, СМИ, госорганов, университетов) в работе не затрагивались. "
      "Цель проверена до начала выполнения.")

    from pathlib import Path
    illustration = Path(__file__).with_name("hcl_tutorial.png")
    if illustration.is_file():
        picture = P("", align="c", indent=False)
        picture.add_run().add_picture(str(illustration), width=Mm(145))
        picture.paragraph_format.keep_with_next = True
        P("Рисунок 1 — Руководство HCL AppScan об учебной цели Altoro Mutual", align="c", indent=False)

    # ---- 2 ----
    H1("2. Результаты WHOIS-анализа")
    P(f"WHOIS относится к родительскому домену {d['whois_domain']}. Источник данных: {w.get('method') or 'получить не удалось'}."
      + (f" Замечания при получении: {w['error']}." if w.get("error") and w.get("method") else ""))
    def short_date(value):
        return datetime.fromisoformat(str(value)).strftime("%d.%m.%Y")

    def whois_text(key, value):
        if key in {"registration", "expiration", "last changed", "last update of RDAP database"} or key.endswith("_date"):
            values = value if isinstance(value, list) else [value]
            return "\n".join(short_date(item) for item in values)
        return fmt(value)

    rows = [(k, whois_text(k, v), "видимое") for k, v in w["visible"].items()]
    rows += [(k, fmt(v), "маскированное") for k, v in w["masked"].items()]
    if rows:
        T("Поля WHOIS-записи", ["Поле", "Значение", "Статус"], rows)
    if w["absent"]:
        P("Поля, пустые или отсутствующие в ответе: " + ", ".join(w["absent"]) + ".")
    if w["scrubbed_items"]:
        P(f"Фильтром исключено: {w['scrubbed_items']} "
          "полей вне списка публичных регистрационных сведений. Их значения не сохранены.")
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
    P("Скрипт использует dnspython и публичные резолверы 1.1.1.1 и 8.8.8.8. "
      "Результаты сверены через Google Public DNS по HTTPS. Запросы A, AAAA, MX, NS и TXT "
      "относились к учебному хосту, поэтому пустой ответ по NS не противоречит наличию "
      "серверов имён у родительского домена в WHOIS.")
    check = d["dns_google"]
    rows = []
    for kind, code in (("A", 1), ("AAAA", 28), ("MX", 15), ("NS", 2), ("TXT", 16), ("DMARC", 16)):
        entry = dn[kind]
        verified = check.get(kind, {})
        answers = [a["data"] for a in verified.get("Answer", []) if a["type"] == code]
        status = {0: "NOERROR", 3: "NXDOMAIN"}.get(verified.get("Status"), "нет подтверждённого ответа")
        rows.append((kind, entry["status"], status, "\n".join(answers or entry["records"]) or "—"))
    for ip, records in dn["PTR"].items():
        verified = check.get("PTR " + ip, {})
        answers = [a["data"] for a in verified.get("Answer", []) if a["type"] == 12]
        status = {0: "NOERROR", 3: "NXDOMAIN"}.get(verified.get("Status"), "нет подтверждённого ответа")
        rows.append(("PTR " + ip, "получен" if records else "не получен", status, "\n".join(answers or records) or "—"))
    T("DNS-записи учебного хоста", ["Тип", "dnspython", "Google DoH", "Значения"], rows)
    P("NOERROR без записи означает, что в ответе нет данных запрошенного типа. "
      "NXDOMAIN означает, что запрошенное имя отсутствует по ответу резолвера. "
      "Результаты по MX, TXT и DMARC относятся к учебному хосту.")

    apex = d["dns_google_apex"]
    P(f"Дата сверки Google DoH для родительского домена: {d['dns_google_apex_date']} (МСК).")
    apex_rows = []
    for kind, code in (("A", 1), ("AAAA", 28), ("MX", 15), ("NS", 2), ("TXT", 16), ("DMARC", 16)):
        reply = apex[kind]
        values = [answer["data"] for answer in reply.get("Answer", []) if answer["type"] == code]
        status = {0: "NOERROR", 3: "NXDOMAIN"}.get(reply.get("Status"), "нет подтверждённого ответа")
        apex_rows.append((kind, status, "\n".join(values) or "—"))
    T("DNS-записи родительского домена " + d["whois_domain"], ["Тип", "Google DoH", "Значения"], apex_rows)
    apex_values = {kind: value for kind, _, value in apex_rows}
    apex_ns = [x["data"] for x in apex["NS"].get("Answer", []) if x["type"] == 2]
    whois_ns = w["visible"].get("name_servers") or []
    if isinstance(whois_ns, str):
        whois_ns = [whois_ns]
    if apex_ns and {n.rstrip(".").lower() for n in apex_ns} == {n.rstrip(".").lower() for n in whois_ns}:
        P(f"Все {len(apex_ns)} серверов имён из Google DoH совпали с WHOIS. Имена в зоне akam.net указывают на Akamai.")
    apex_notes = []
    if apex["MX"].get("Status") == 0 and apex_values["MX"] == "—":
        apex_notes.append("Google DoH вернул NOERROR без MX для testfire.net.")
    for kind, prefix in (("TXT", "v=spf1"), ("DMARC", "v=DMARC1")):
        for record in apex_values[kind].splitlines():
            if record.lower().startswith(prefix.lower()):
                policy = re.search(r"(?:^|;)[ ]*p=([^; ]+)", record)
                if kind == "TXT":
                    apex_notes.append(f"TXT содержит SPF-политику {record}.")
                elif policy:
                    apex_notes.append(f"_dmarc.testfire.net публикует DMARC с политикой p={policy.group(1)}.")
                break
    if apex_notes:
        P(" ".join(apex_notes))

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
            ("Действителен с (UTC)", short_date(tls["not_before"])), ("Действителен по (UTC)", short_date(tls["not_after"])),
            ("SAN", ", ".join(tls["san"]) or "–"),
            ("Версия TLS / шифр", f"{tls['tls_version']} / {tls['cipher']}"),
            ("Цепочка доверена системой", "да" if tls["chain_verified"] else "нет")])
        if not tls["chain_verified"]:
            P(f"Проверка доверия не прошла. {tls['error']}. Для чтения предъявленного сертификата "
              "выполнено отдельное TLS-рукопожатие без проверки доверия. HTTP-данные не запрашивались.")
            if "expired" in (tls.get("error") or "").lower():
                observation = datetime.strptime(d["run_at"], "%d.%m.%Y %H:%M")
                expired = datetime.fromisoformat(tls["not_after"])
                elapsed = (observation.date() - expired.date()).days
                P(f"Sectigo выдал сертификат с проверкой домена (DV). Единственное имя в SAN — {target}. "
                  f"К дате проверки с окончания срока действия прошло {elapsed} календарных дней, примерно пять месяцев. "
                  "При обычном открытии браузер предупредил бы о просрочке. С точки зрения жизненного цикла "
                  "сертификатов (лекция 7) это наблюдение показывает, что на момент проверки хост "
                  "продолжал предъявлять просроченный сертификат.")
    else:
        P(f"Получить сертификат не удалось: {tls.get('error')}.")
    H2("4.2. Логи Certificate Transparency")
    if ct["error"]:
        P(f"Поиск в crt.sh завершился ошибкой. {ct['error']}.")
    else:
        name_count = "одно уникальное имя" if len(ct["names"]) == 1 else f"уникальных имён: {len(ct['names'])}"
        P(f"Записей в ответе crt.sh по запросу %.{d['whois_domain']}: {ct['certs_found']}. "
          f"В выборке — {name_count}. Повторные выпуски и публикация предсертификатов "
          "могут создавать несколько записей для одного имени.")
        if ct["names"]:
            T("Имена в Certificate Transparency", ["Имя", "Сопоставление"],
              [(n, "Учебный хост" if n == target else "Дополнительное имя в выборке")
               for n in ct["names"][:CT_RESOLVE_LIMIT]])
        extra = set(ct["names"]) - {target, d["whois_domain"]}
        P(f"Дополнительных имён относительно учебного хоста: {len(extra)}. "
          "Вывод ограничен ответом crt.sh. Доступность имён из журналов отдельно не проверялась.")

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
          + "; ".join(f"{ip} – сеть {v.get('name')}, {('страна ' + v['country']) if v.get('country') else 'страна в RDAP не указана'}, диапазон {v.get('range')}"
                      if "error" not in v else f"{ip} – {v['error']}" for ip, v in d["ip_rdap"].items()) + ".")

    # ---- 6 ----
    H1("6. Итоговый технический профиль")
    reg = first(w["visible"].get("registrar"))
    cr = first(w["visible"].get("creation_date") or w["visible"].get("registration"))
    ex = first(w["visible"].get("expiration_date") or w["visible"].get("expiration"))
    parts = []
    s1 = f"Родительский домен {d['whois_domain']} "
    s1 += f"зарегистрирован через регистратора {reg}" if reg else "зарегистрирован через регистратора, имя которого в полученной записи не определено"
    if cr:
        s1 += f". Дата создания — {short_date(cr)}"
    if ex:
        s1 += f". Дата окончания регистрации — {short_date(ex)}"
    parts.append(s1 + ".")
    if w["masked"]:
        parts.append("Данные регистранта маскированы (поля: " + ", ".join(w["masked"]) + "), поэтому "
                     "установить владельца по WHOIS нельзя; это ограничение метода, а не вывод об "
                     "отсутствии владельца.")
    else:
        parts.append("Среди полученных полей нет явно маскированных, но персональные контакты в "
                     "отчёт не включены.")
    if apex_ns and all(n.rstrip(".").lower().endswith(".akam.net") for n in apex_ns):
        parts.append(f"Для testfire.net Google DoH показал {len(apex_ns)} серверов Akamai.")
    parts.append("A-записи учебного хоста — " + (", ".join(ips) if ips else "не получены") + ".")
    parts.extend(apex_notes)
    if d["ip_rdap"]:
        network = next(iter(d["ip_rdap"].values()))
        if "error" not in network:
            country = "страна " + network["country"] if network.get("country") else "страна в RDAP не указана"
            parts.append(f"По RDAP IPv4 относится к сети {network['name']}, {country}.")
    if "subject" in tls:
        parts.append(f"Хост предъявил сертификат, выданный {tls.get('issuer_org') or tls['issuer']}, "
                     f"со сроком действия {short_date(tls['not_before'])} — {short_date(tls['not_after'])}; в SAN указано "
                     f"имён: {len(tls['san'])}.")
        if not tls["chain_verified"]:
            parts.append("Сертификат просрочен." if "expired" in (tls.get("error") or "").lower() else "Проверка доверия сертификата не прошла.")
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
        ("Сверка Google DoH", "passive", "чтение опубликованных DNS-записей через публичный резолвер"),
        ("Методология индекса устройств", "описательно", "разобран способ чтения готового индекса")])
    P("Активные действия, которые сознательно не выполнялись: сканирование портов и сервисов (например, "
      "nmap); попытки подключения к нестандартным сервисам; перебор (brute-force) поддоменов прямыми "
      "запросами к серверам цели; проверка уязвимостей; любые попытки получить доступ к системе. "
      "Причина: правовой шлюз практики (раздел 4 задания) ограничивает работу исключительно пассивной "
      "разведкой, а несанкционированное сканирование чужих систем может квалифицироваться как "
      "противоправное действие по законодательству ряда стран независимо от намерений исследователя. "
      "Документация HCL подтверждает назначение площадки для обучения AppScan. В ПЗ7 применены методы, перечисленные в разделе 4 задания.")
    P("Правовая оценка. Цель относится к категории (" + d["category"] + ") правового шлюза; все выполненные "
      "шаги отнесены к пассивным и обоснованы выше; персональные данные третьих лиц в отчёт не включены.")

    H1("Вывод")
    P("В ходе работы выполнен пассивный сбор данных об учебном ресурсе demo.testfire.net. "
      f"WHOIS позволяет установить регистратора {reg or 'по открытым данным'}, дату создания "
      f"родительского домена ({short_date(cr) if cr else 'не получена'}) и серверы имён при маскировке "
      "части контактных полей. DNS подтвердил A-запись хоста и показал настройки NS, SPF и DMARC "
      "родительского домена. "
      + (f"Срок сертификата {tls['issuer_org'] or tls['issuer']} истёк {short_date(tls['not_after'])}. "
         if "expired" in (tls.get("error") or "").lower() else "")
      + ("В ответе crt.sh встретилось только имя демохоста. " if ct["names"] == [target] else "")
      + "Раздел о Shodan/Censys описывает методику работы "
      "с готовым индексом. Активное сканирование не выполнялось.")

    H1("Этический чек-лист перед сдачей")
    T("Чек-лист", ["Пункт", "Статус"], [
        ("Цель проверена, категория явно указана в отчёте", "выполнено"),
        ("Активное сканирование портов/сервисов не выполнялось", "выполнено"),
        ("Все действия обоснованы как пассивные (раздел 7)", "выполнено"),
        ("Персональные данные третьих лиц отсутствуют или анонимизированы",
         f"выполнено (анонимизировано элементов: {w['scrubbed_items']})"),
        ("Домен цели вынесен в начало скрипта", "выполнено"),
        ("Рефлексия passive vs active содержит конкретные примеры", "выполнено"),
        ("Сомнения в допустимости цели", "Сомнений не возникло. Хост создан HCL для демонстрации и обучения.")])

    H1("Приложение А. Файлы практической работы")
    P("Исходный код приложен отдельным файлом pz7_full.py. Библиотеки указаны в requirements.txt. "
      "Основная выгрузка сохранена в pz7_results.json, ответы Google Public DNS для хоста — в dns_google.json, для родительского домена — в dns_google_apex.json. "
      "Обезличенные сведения WHOIS сохранены в whois_testfire.net.txt, а список имён CT доступен "
      "в поле ct.names основной выгрузки.")
    for table in doc.tables:
        table.rows[0]._tr.get_or_add_trPr().append(OxmlElement("w:tblHeader"))
        for row in table.rows:
            row._tr.get_or_add_trPr().append(OxmlElement("w:cantSplit"))
    doc.save(path)


def save_whois_summary(data):
    whois = data["whois"]
    lines = [f"{data['run_at']} (МСК). WHOIS: {data['whois_domain']}",
             f"Источник: {whois['method']}", "", "Публичные регистрационные поля"]
    lines.extend(f"{key}: {fmt(value)}" for key, value in whois["visible"].items())
    lines.extend(["", "Поля с маркерами маскировки источника"])
    lines.extend(f"{key}: [замаскировано источником]" for key in whois["masked"])
    lines.append(f"Дополнительно исключено полей: {whois['scrubbed_items']}")
    with open("whois_testfire.net.txt", "w", encoding="utf-8") as file:
        file.write("\n".join(lines) + "\n")


def main():
    check_gate()
    d = TARGET_DOMAIN.strip().lower()
    data = {"target": d, "category": TARGET_CATEGORY, "justification": TARGET_JUSTIFICATION,
            "run_at": datetime.now().strftime("%d.%m.%Y %H:%M")}
    print("[1/6] WHOIS...");   data["whois_domain"] = WHOIS_DOMAIN; data["whois"] = whois_recon(WHOIS_DOMAIN)
    print("[2/6] DNS...");     data["dns"] = dns_recon(d)
    data["dns_google"] = crosscheck_dns(d, data["dns"]["A"]["records"])
    with open(OUT_DNS_CHECK, "w", encoding="utf-8") as file:
        json.dump(data["dns_google"], file, ensure_ascii=False, indent=2)
    data["dns_google_apex_date"] = datetime.now().strftime("%d.%m.%Y")
    data["dns_google_apex"] = crosscheck_dns(WHOIS_DOMAIN)
    with open(OUT_DNS_APEX, "w", encoding="utf-8") as file:
        json.dump(data["dns_google_apex"], file, ensure_ascii=False, indent=2)
    print("[3/6] TLS...");     data["tls"] = tls_recon(d)
    print("[4/6] CT-логи..."); data["ct"] = ct_recon(WHOIS_DOMAIN)
    data["ct_resolved"] = resolve_names(data["ct"]["names"], CT_RESOLVE_LIMIT) if RESOLVE_CT_NAMES else {}
    ips = data["dns"]["A"]["records"]
    print("[5/6] RDAP по IP / индекс устройств...")
    data["ip_rdap"] = ip_rdap(ips)
    data["shodan"] = shodan_lookup(ips)
    with open(OUT_JSON, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2, default=str)
    print("[6/6] Сборка отчёта Word...")
    save_whois_summary(data)
    build_docx(data, OUT_DOCX)
    print(f"Готово: {OUT_DOCX} и {OUT_JSON}")


if __name__ == "__main__":
    main()