"""Harmless structured values real applications send: the hard negatives of the payload model.

payload_v5 learnt that a ';', a pair of quotes, a '|' or a backslash means an attack, because its
public attack lists carried browser User-Agents and Windows paths labelled as attacks and its
benign data was mostly prose. These families teach the opposite: short lists, preference and
consent cookies, CSV rows, domain shorthand, quoted strings, paths and header values are
normal. All synthetic, no production data.

Each family is a list of patterns (functions of a Random). Patterns, not single values, are
split between train, validation and test, so the test set holds patterns the model never saw.
"""

from __future__ import annotations

import json
import random
import string
from typing import Callable

Pattern = Callable[[random.Random], str]

_GIVEN = ("Lea", "Noah", "Mia", "Luca", "Elif", "Matteo", "Léa", "Jonas", "Nora", "Maya", "Liam", "Yuki", "Priya", "Omar", "Marie-Claire")
_FAMILY = ("Miller", "Rossi", "Favre", "Ammann", "O'Hara", "D'Amico", "Tanaka", "Patel", "Nguyen", "Silva", "de la Cruz", "MacLeod")
_TOWNS = ("Austin", "Bristol", "Denver", "Lyon", "Osaka", "Toronto", "Portland", "Cork", "Munich", "Seattle")
_WORDS = ("grid", "list", "compact", "wide", "auto", "fixed", "open", "closed", "left", "right", "top", "none", "all")
_HOSTS = ("intranet.example.org", "portal.example.org", "app.example.net", "service.example.org")


def _tok(rng: random.Random, n: int, alphabet: str = string.ascii_letters + string.digits) -> str:
    return "".join(rng.choice(alphabet) for _ in range(n))


def _w(rng: random.Random) -> str:
    return rng.choice(_WORDS)


def _short_id(rng: random.Random) -> str:
    return f"{rng.choice(string.ascii_lowercase)}{rng.randint(0, 999)}"


# --- separators in short values -------------------------------------------------------------
SEMICOLON_SHORT: list[Pattern] = [
    lambda r: f"{_short_id(r)};{_short_id(r)}",
    lambda r: ";".join(_short_id(r) for _ in range(r.randint(2, 5))),
    lambda r: f"{r.randint(0, 99)};{r.randint(0, 99)}",
    lambda r: f"{_w(r)};{_w(r)};{r.randint(1, 50)}",
    lambda r: f"{_short_id(r)};",
    lambda r: f"{r.choice(['on', 'off', 'yes', 'no', 'true', 'false'])};{r.choice(['on', 'off', '1', '0'])}",
]
PIPE_COLON_COMMA: list[Pattern] = [
    lambda r: "|".join(str(r.randint(0, 99)) for _ in range(r.randint(2, 6))),
    lambda r: "|".join(f"{_short_id(r)}:{r.randint(0, 999)}" for _ in range(r.randint(2, 4))),
    lambda r: ",".join(str(r.randint(1, 9999)) for _ in range(r.randint(2, 8))),
    lambda r: f"{_w(r)}:{r.randint(0, 9)},{_w(r)}:{r.randint(0, 9)}",
    lambda r: f"{r.randint(1, 99)}x{r.randint(1, 99)}|{_w(r)}",
]
PREFERENCE_COOKIES: list[Pattern] = [
    lambda r: f"{r.choice('dvpst')}{r.randint(0, 9)};{r.choice('cwhk')}{r.randint(1, 999)}",
    lambda r: f"layout={_w(r)};density={r.choice(['s', 'm', 'l'])};lang={r.choice(['de', 'fr', 'it', 'rm', 'en'])}",
    lambda r: f"{r.choice(['sidebar', 'panel', 'nav'])}:{_w(r)};width:{r.randint(120, 480)}",
    lambda r: f"cols={r.randint(1, 12)}&rows={r.randint(5, 100)}&sort={r.choice(['date', 'name', 'id'])}.{r.choice(['asc', 'desc'])}",
    lambda r: f"v{r.randint(1, 4)}|{r.randint(1000, 9999)}|{r.choice(['de-DE', 'fr-FR', 'it-IT'])}",
    lambda r: f"tz=UTC;fmt={r.choice(['dd.MM.yyyy', 'yyyy-MM-dd'])};units={r.choice(['metric', 'si'])}",
]
CONSENT_COOKIES: list[Pattern] = [
    lambda r: (f"isGDPRApplied=true&datestamp=Mon+Nov+{r.randint(1, 28):02d}+2026+{r.randint(0, 23):02d}%3A{r.randint(0, 59):02d}%3A00+GMT%2B0100"
               f"&version=2026{r.randint(1, 12):02d}.1.0&groups=C0001%3A1%2CC0002%3A{r.randint(0, 1)}%2CC0004%3A{r.randint(0, 1)}"),
    lambda r: ("{necessary:true,preferences:" + r.choice(["true", "false"]) + ",statistics:" + r.choice(["true", "false"])
               + ",marketing:false,method:'" + r.choice(["explicit", "implied"]) + "',ver:" + str(r.randint(1, 3))
               + ",utc:" + str(r.randint(1_700_000_000_000, 1_799_999_999_999)) + ",region:'ch'}"),
    lambda r: f"consentid:{_tok(r, 24)},consent:yes,action:yes,necessary:yes,functional:{r.choice(['yes', 'no'])},analytics:{r.choice(['yes', 'no'])}",
    lambda r: '{"categories":["necessary"' + r.choice(['', ',"analytics"']) + '],"revision":' + str(r.randint(0, 3)) + ',"consentId":"' + _tok(r, 12) + '"}',
    lambda r: f"cookies_policy=%7B%22essential%22%3Atrue%2C%22settings%22%3A{r.choice(['true', 'false'])}%2C%22usage%22%3A{r.choice(['true', 'false'])}%7D",
]
ANALYTICS_COOKIES: list[Pattern] = [
    lambda r: f"GA1.{r.randint(1, 2)}.{r.randint(10**8, 10**10)}.{r.randint(1_700_000_000, 1_799_999_999)}",
    lambda r: f"GS1.1.{r.randint(1_700_000_000, 1_799_999_999)}.{r.randint(1, 40)}.{r.randint(0, 1)}.{r.randint(1_700_000_000, 1_799_999_999)}.0.0.0",
    lambda r: f"{_tok(r, 16, '0123456789abcdef')}.{r.randint(1_700_000_000, 1_799_999_999)}.{r.randint(1, 30)}.{r.randint(1_700_000_000, 1_799_999_999)}.",
    lambda r: f"fb.{r.randint(0, 2)}.{r.randint(10**12, 10**13)}.{r.randint(10**8, 10**10)}",
    lambda r: f"_hjSession_{r.randint(10**5, 10**7)}=eyJpZCI6Ij{_tok(r, 30)}",
]

# --- lists, ranges, identifiers --------------------------------------------------------------
NUMERIC_RANGES: list[Pattern] = [
    lambda r: f"2026-{r.randint(1, 12):02d}-{r.randint(1, 28):02d};2027-{r.randint(1, 12):02d}-{r.randint(1, 28):02d}",
    lambda r: f"{r.randint(6, 11):02d}:{r.choice(['00', '15', '30', '45'])}-{r.randint(12, 19):02d}:{r.choice(['00', '30'])}",
    lambda r: f"{45 + r.random():.4f},{6 + r.random() * 4:.4f}",
    lambda r: f"{r.randint(1, 500)}..{r.randint(501, 999)}",
    lambda r: f">={r.randint(0, 5)}.{r.randint(0, 20)},<{r.randint(6, 9)}",
    lambda r: f"{r.randint(1, 31):02d}.{r.randint(1, 12):02d}.{r.randint(1930, 2026)}",
    lambda r: f"[{r.randint(0, 50)} TO {r.randint(51, 100)}]",
]
CONTACT_IDS: list[Pattern] = [
    lambda r: f"{r.choice(_GIVEN).lower().replace(' ', '')}.{r.choice(_FAMILY).lower().replace(chr(39), '').replace(' ', '')}@example.org;info@example.org",
    lambda r: f"+{r.choice(['1 512', '44 20', '49 30', '41 31', '33 1'])} {r.randint(100, 999)} {r.randint(10, 99)} {r.randint(10, 99)}",
    lambda r: f"{r.choice(['GB', 'DE', 'FR', 'NL', 'CH'])}{r.randint(10, 99)} {r.randint(1000, 9999)} {r.randint(1000, 9999)} {r.randint(1000, 9999)} {r.randint(1000, 9999)} {r.randint(0, 9)}",
    lambda r: f"{r.randint(100, 999)}.{r.randint(1000, 9999)}.{r.randint(1000, 9999)}.{r.randint(10, 99)}",
    lambda r: f"{r.choice(_FAMILY)}, {r.choice(_GIVEN)}; {r.choice(_FAMILY)}, {r.choice(_GIVEN)}",
]
QUERY_DSL: list[Pattern] = [
    lambda r: f"{r.choice(['status', 'type', 'state'])}:eq:{_w(r)};{r.choice(['owner', 'dept'])}:in:{r.randint(1, 9)},{r.randint(10, 99)}",
    lambda r: f"{r.choice(['name', 'date', 'size'])},-{r.choice(['created', 'id', 'updated'])}",
    lambda r: ",".join(r.sample(["id", "name", "email", "created_at", "status", "owner", "dept_id"], r.randint(2, 5))),
    lambda r: f"sort={r.choice(['name', 'date'])}:{r.choice(['asc', 'desc'])};page={r.randint(1, 40)};size={r.choice([10, 25, 50])}",
    lambda r: f"k{r.randint(1, 9)}=v{r.randint(1, 99)};k{r.randint(10, 19)}=v{r.randint(1, 99)}",
    lambda r: f"$top={r.randint(5, 100)}&$skip={r.randint(0, 500)}&$orderby={r.choice(['name', 'date'])} {r.choice(['asc', 'desc'])}",
]
DOMAIN_SHORTHAND: list[Pattern] = [
    lambda r: ";".join(f"{r.choice('IJKEC')}{r.randint(10, 99)}.{r.randint(0, 9)}" for _ in range(r.randint(2, 4))),
    lambda r: f"RR {r.randint(95, 170)}/{r.randint(55, 105)} mmHg; HF {r.randint(45, 120)}/min",
    lambda r: f"LVEF {r.randint(20, 70)}%; LVEDD {r.randint(38, 70)} mm; TAPSE {r.randint(10, 28)} mm",
    lambda r: f"NYHA {r.choice(['I', 'II', 'III'])}-{r.choice(['II', 'III', 'IV'])}; CCS {r.randint(0, 4)}",
    lambda r: f"Hb {r.randint(90, 170)} g/l; Krea {r.randint(40, 180)} umol/l; CRP <{r.randint(1, 9)}",
    lambda r: f"{r.choice(['Aspirin', 'Metoprolol', 'Atorvastatin', 'Ramipril'])} {r.choice(['5', '10', '25', '100'])} mg 1-0-{r.randint(0, 1)}",
    lambda r: f"{r.choice(['BD', 'RR', 'BP', 'TA'])} {r.randint(90, 180)}/{r.randint(50, 110)}; {r.choice(['Puls', 'HF', 'HR', 'FC'])} {r.randint(40, 130)}",
    lambda r: f"SpO2 {r.randint(85, 100)}%; AF {r.randint(10, 30)}/min; T {r.randint(35, 40)}.{r.randint(0, 9)} °C",
    lambda r: f"GCS {r.randint(3, 15)}; VAS {r.randint(0, 10)}/10; {r.choice(['Mobilisation', 'Mobilisierung', 'mobilisation'])} {r.choice(['ok', 'eingeschränkt', 'partielle'])}",
    lambda r: f"{r.choice(['Dosis', 'Dose', 'Posologie'])} {r.randint(1, 20)} mg/kg/d; max {r.randint(50, 500)} mg",
    lambda r: f"INR {r.randint(1, 4)}.{r.randint(0, 9)} (Ziel 2-3); Marcoumar {r.choice(['1/4', '1/2', '3/4', '1'])}-{r.choice(['0', '1/4', '1/2'])}-0",
    lambda r: f"EKG: SR {r.randint(50, 110)}/min, PQ {r.randint(120, 220)} ms, QRS {r.randint(80, 140)} ms; {r.choice(['keine', 'diskrete'])} ST-Hebungen",
    lambda r: f"Stent {r.choice(['RIVA', 'RCX', 'RCA', 'LAD'])} {r.randint(2, 4)}.{r.choice(['0', '25', '5', '75'])}x{r.randint(8, 38)} mm; TIMI {r.randint(0, 3)}",
    lambda r: f"{r.choice(['Na', 'K', 'Ca', 'Mg'])} {r.randint(1, 150)}.{r.randint(0, 9)} mmol/l | {r.choice(['eGFR', 'GFR'])} {r.randint(15, 120)} ml/min/1.73m2",
]
FORMULAS: list[Pattern] = [
    lambda r: f"({r.randint(1, 9)}+{r.randint(1, 9)})*{r.randint(2, 9)}-{r.randint(1, 9)}/{r.randint(2, 4)}",
    lambda r: f"{r.choice('abcxyz')}>={r.randint(1, 99)} && {r.choice('abcxyz')}<{r.randint(1, 99)}",
    lambda r: f"{r.randint(1, 9)}/{r.randint(2, 9)}",
    lambda r: f"f(x)={r.randint(1, 5)}x^{r.randint(2, 3)}+{r.randint(1, 9)}",
    lambda r: f"=SUM(A{r.randint(1, 9)}:A{r.randint(10, 99)})",
    lambda r: f"BMI={r.randint(17, 40)}.{r.randint(0, 9)}; BSA={r.randint(1, 2)}.{r.randint(10, 99)}",
    lambda r: f"{r.choice(['score', 'total', 'risk'])} = {r.randint(1, 9)}*{r.choice(['age', 'w', 'x'])} + {r.randint(1, 50)}",
    lambda r: f"({r.choice(['a', 'b', 'n'])}+{r.randint(1, 9)})/({r.choice(['c', 'm'])}-{r.randint(1, 9)}) <= {r.randint(1, 99)}",
    lambda r: f"{r.randint(1, 99)}% of {r.randint(100, 9999)} = {r.randint(1, 999)}.{r.randint(0, 99)}",
    lambda r: f"IF({r.choice(['A', 'B', 'C'])}{r.randint(1, 99)}>{r.randint(1, 99)};\"{r.choice(['ja', 'oui', 'yes'])}\";\"{r.choice(['nein', 'non', 'no'])}\")",
]

# --- text with quotes, apostrophes, escapes ---------------------------------------------------
QUOTED_TEXT: list[Pattern] = [
    lambda r: f'"{r.choice(_GIVEN)} {r.choice(_FAMILY)}"',
    lambda r: f"'{r.choice(_TOWNS)}'",
    lambda r: f'"exact phrase" {r.choice(_TOWNS)} -{_w(r)}',
    lambda r: f'"{r.choice(_WORDS)}"',
    lambda r: f"{r.choice(_FAMILY)}'s {r.choice(['report', 'appointment', 'referral'])}",
]
HTML_ESCAPED: list[Pattern] = [
    lambda r: f"&lt;{r.choice('bipu')}&gt;{r.choice(_WORDS)}&lt;/{r.choice('bipu')}&gt;",
    lambda r: f"{r.choice(_FAMILY)} &amp; {r.choice(_FAMILY)}",
    lambda r: f"&quot;{r.choice(_TOWNS)}&quot;",
    lambda r: f"{r.randint(1, 9)} &gt; {r.randint(1, 9)}",
    lambda r: f"&#39;{r.choice(_WORDS)}&#39;",
]
PROSE_SEMICOLONS: list[Pattern] = [
    lambda r: f"L'appuntamento è il {r.randint(1, 28)}.{r.randint(1, 12)}; portare l'impegnativa.",
    lambda r: f"Kontrolle in {r.randint(1, 12)} Monaten; {r.choice(_GIVEN)} informiert.",
    lambda r: f"Rendez-vous à {r.choice(_TOWNS)} l'après-midi; merci d'arriver {r.randint(5, 20)} min avant.",
    lambda r: f"{r.choice(_FAMILY)} AG; {r.choice(_TOWNS)}; Abteilung {r.choice(['Kardiologie', 'Pflege', 'Labor'])}",
    lambda r: f"Bemerkung: \"{r.choice(['erledigt', 'offen', 'Rückruf'])}\" – {r.choice(_GIVEN)}; siehe Verlauf.",
    lambda r: f"It's {r.choice(_GIVEN)}'s turn; we'll meet at {r.randint(8, 17)}:00.",
]
CSV_ROWS: list[Pattern] = [
    lambda r: f"{r.choice(_GIVEN)};{r.choice(_FAMILY)};{r.randint(1930, 2010)}-{r.randint(1, 12):02d}-{r.randint(1, 28):02d};{r.choice(_TOWNS)}",
    lambda r: f'{r.randint(1, 99999)},"{r.choice(_TOWNS)}",{r.randint(0, 999)}.{r.randint(0, 99):02d},{r.choice(["ja", "nein"])}',
    lambda r: "\t".join([r.choice(_GIVEN), r.choice(_FAMILY), str(r.randint(1, 99))]),
    lambda r: f"{r.choice(_FAMILY)}|{r.choice(_GIVEN)}|{r.randint(1000, 9999)}|{r.choice(_TOWNS)}",
]
TINY_JSON: list[Pattern] = [
    lambda r: '{"' + r.choice(["a", "id", "n", "ok"]) + '":' + str(r.randint(0, 9)) + "}",
    lambda r: "[" + ",".join(f'"{_w(r)}"' for _ in range(r.randint(1, 4))) + "]",
    lambda r: r.choice(["null", "[]", "{}", "true", "false", '""']),
    lambda r: '{"ids":[' + ",".join(str(r.randint(1, 9999)) for _ in range(r.randint(1, 6))) + "]}",
    lambda r: '{"q":"' + r.choice(["Order #42; priority", "Callback; afternoon", "Austin; Dallas"]) + '","page":' + str(r.randint(1, 9)) + "}",
]

# --- paths, URLs, headers, clients ------------------------------------------------------------
WINDOWS_PATHS: list[Pattern] = [
    lambda r: f"C:\\Users\\{r.choice(_GIVEN).lower()}\\Documents\\{r.choice(['Report', 'Export', 'Scan', 'Bericht'])} ({r.randint(1, 9)}).pdf",
    lambda r: f"\\\\{r.choice(['fs01', 'nas', 'files'])}\\{r.choice(['Dept', 'Shared', 'Projects'])}\\{r.randint(2020, 2027)}\\{_w(r)}.xlsx",
    lambda r: f"D:\\Data\\{r.choice(['import', 'export'])}\\{_w(r)}_{r.randint(1, 999)}.csv",
    lambda r: f'C:\\{r.choice(["Program Files", "Program Files (x86)"])}\\{r.choice(["Vendor", "Tools", "Office"])}\\{_w(r)}.exe',
    lambda r: f'"C:\\{r.choice(["Program Files", "Program Files (x86)"])}\\{r.choice(["Vendor", "App", "Sync"])}\\{r.choice(["client", "sync", "updater"])}.exe" --profile={r.choice(["default", "work", "prod"])} /silent',
    lambda r: f'"C:\\{r.choice(["Program Files", "Program Files (x86)"])}\\{r.choice(["Backup", "Monitor", "Agent"])}\\svc.exe" /quiet --log={r.choice(["info", "warn"])}',
    lambda r: f'"C:\\Tools\\{r.choice(["cli", "runner", "exporter"])}.exe" --mode={r.choice(["fast", "full"])} --lang={r.choice(["en", "de", "fr"])}',
    lambda r: f"{r.choice(['Scan', 'Photo', 'Brief'])} {r.randint(1, 9)} (copy).{r.choice(['pdf', 'jpg', 'docx'])}",
]
APP_PATHS: list[Pattern] = [
    lambda r: f"/{r.choice(['de', 'fr', 'it'])}/{_w(r)}/seite-{r.randint(1, 99)}",
    lambda r: f"/app/#/{r.choice(['patients', 'cases', 'orders'])}/{r.randint(1, 99999)}?tab={_w(r)}",
    lambda r: f"/rest/{r.choice(['depts', 'units'])}/{r.randint(1, 99)}/form/{_tok(r, 3, string.ascii_uppercase)};jsessionid={_tok(r, 32, '0123456789ABCDEF')}",
    lambda r: f"https://{r.choice(_HOSTS)}/{_w(r)}?next=%2F{_w(r)}%3Ftab%3D{r.randint(1, 9)}",
    lambda r: f"/service/{_w(r)}.php?wsdl",
    lambda r: f"/index.php?id={_w(r)}__{_tok(r, 5, string.ascii_uppercase)}&L={r.choice(['de', 'fr'])}",
]
JSF_VALUES: list[Pattern] = [
    lambda r: f"{r.choice(['mainForm', 'form', 'editForm'])}:{r.choice(['dataTable', 'tbl', 'list'])}:{r.randint(0, 199)}:{r.choice(['edit', 'delete', 'view'])}Btn",
    lambda r: f"form:j_idt{r.randint(1, 999)}:j_idt{r.randint(1, 999)}",
    lambda r: f"{r.randint(-9 * 10**18, -10**17)}:{r.randint(-9 * 10**18, -10**17)}",
    lambda r: f"javax.faces.partial.render={r.choice(['mainForm:messages', '@form', 'growl'])} {r.choice(['mainForm:table', 'panel'])}",
    lambda r: f"{r.choice(['AJAXREQUEST=_viewRoot', 'javax.faces.behavior.event=change', 'primefaces.nonce=' + _tok(r, 16)])}",
]
HEADER_VALUES: list[Pattern] = [
    lambda r: f'W/"{_tok(r, 8, "0123456789abcdef")}-{_tok(r, 12, "0123456789abcdef")}"',
    lambda r: f'"{_tok(r, 40, "0123456789abcdef")}"',
    lambda r: f'attachment; filename="{r.choice(["Bericht", "Export", "Liste"])} ({r.randint(1, 9)}).{r.choice(["pdf", "csv", "xlsx"])}"',
    lambda r: f"max-age={r.randint(0, 86400)}, {r.choice(['must-revalidate', 'private', 'no-transform'])}",
    lambda r: f"for={r.randint(1, 223)}.{r.randint(0, 255)}.{r.randint(0, 255)}.{r.randint(1, 254)};proto=https;host={r.choice(_HOSTS)}",
    lambda r: f"multipart/form-data; boundary=----WebKitFormBoundary{_tok(r, 16)}",
    lambda r: f'Digest username="{_w(r)}", realm="{r.choice(_HOSTS)}", nonce="{_tok(r, 16)}", uri="/{_w(r)}", qop=auth',
]
CLIENT_AGENTS: list[Pattern] = [
    lambda r: f"okhttp/{r.randint(3, 5)}.{r.randint(0, 12)}.{r.randint(0, 9)}",
    lambda r: f"Apache-HttpClient/{r.randint(4, 5)}.{r.randint(0, 5)}.{r.randint(1, 14)} (Java/{r.randint(8, 21)}.0.{r.randint(1, 20)})",
    lambda r: f"python-requests/2.{r.randint(20, 33)}.{r.randint(0, 3)}",
    lambda r: f"Mozilla/3.0 (compatible; Indy Library)",
    lambda r: f"{r.choice(['Registry-Client', 'Sync-Agent', 'Scanner'])}/{r.randint(1, 9)}.{r.randint(0, 9)} ({r.choice(['Windows 10', 'Windows 11', 'macOS 15'])}; {r.choice(['de-DE', 'fr-FR'])})",
    lambda r: f"Microsoft Office/16.0 (Windows NT 10.0; Microsoft {r.choice(['Word', 'Excel', 'Outlook'])} 16.0.{r.randint(10000, 19999)}; Pro)",
    lambda r: f"Dalvik/2.1.0 (Linux; U; Android {r.randint(10, 15)}; {r.choice(['Pixel 8', 'SM-A546B', 'moto g84'])} Build/{_tok(r, 6, string.ascii_uppercase + string.digits)})",
]
TOKENS_ENCODED: list[Pattern] = [
    lambda r: f"s%3A{_tok(r, 32)}.{_tok(r, 43)}",
    lambda r: f"{_tok(r, 8, '0123456789abcdef')}-{_tok(r, 4, '0123456789abcdef')}-{_tok(r, 4, '0123456789abcdef')}",
    lambda r: f"{r.choice('dvpst')}{r.randint(0, 9)}%3B{r.choice('cwhk')}{r.randint(1, 999)}",
    lambda r: f"{r.choice(_FAMILY).replace(chr(39), '%27')}%20%26%20{r.choice(_FAMILY).replace(chr(39), '%27')}",
    lambda r: f"2026-{r.randint(1, 12):02d}-{r.randint(1, 28):02d}T{r.randint(0, 23):02d}%3A{r.randint(0, 59):02d}%3A00Z",
]
SEARCH_WORDS: list[Pattern] = [
    lambda r: f"{r.choice(['select', 'drop', 'delete', 'insert', 'update', 'union', 'exec', 'alert', 'script', 'sleep'])} {r.choice(['account', 'plan', 'menu', 'row', 'profile', 'bank', 'study', 'settings', 'presentation'])}",
    lambda r: f"how to {r.choice(['execute a will', 'select a doctor', 'drop a course', 'update my address', 'cat sit'])}",
    lambda r: f"{r.choice(['order by', 'group by', 'sort by'])} {r.choice(['date', 'name', 'ward'])}",
    lambda r: f"{r.choice(['id', 'cat', 'ls', 'nc'])} {r.choice(['card', 'food', 'bag', 'state'])} {r.choice(_TOWNS)}",
]
GLOBS_VERSIONS: list[Pattern] = [
    lambda r: f"{_w(r)}_{r.randint(2020, 2027)}*.{r.choice(['pdf', 'xlsx', 'csv'])}",
    lambda r: f"*/{r.randint(1, 30)} * * * *",
    lambda r: f"{r.choice(['^', '~', '>='])}{r.randint(0, 9)}.{r.randint(0, 30)}.{r.randint(0, 9)}",
    lambda r: f"v{r.randint(1, 9)}.{r.randint(0, 20)}.{r.randint(0, 9)}-{r.choice(['rc', 'beta', 'alpha'])}.{r.randint(1, 5)}",
    lambda r: f"[A-Z]{{{r.randint(1, 3)}}}[0-9]{{{r.randint(2, 6)}}}",
]

# Harmless values close to the new attack generators: URLs with IPs/ports/callbacks, JSON
# schema keys starting with '$', words like sleep/select/order in plain text, md5-like hashes.
LOOKALIKES: list[Pattern] = [
    lambda r: f"https://{r.randint(1, 223)}.{r.randint(0, 255)}.{r.randint(0, 255)}.{r.randint(1, 254)}/{_w(r)}",
    lambda r: f"http://{r.choice(_HOSTS)}:{r.choice([8080, 8443, 9000, 3000])}/{_w(r)}/{r.randint(1, 999)}",
    lambda r: f"https://{r.choice(_HOSTS)}/oauth/callback?state={_tok(r, 16)}&code={_tok(r, 24)}",
    lambda r: '{"$schema":"https://json-schema.org/draft/2020-12/schema","$id":"https://' + r.choice(_HOSTS) + '/' + _w(r) + '.json"}',
    lambda r: '{"$ref":"#/components/schemas/' + r.choice(["Patient", "Order", "Visit", "User"]) + '"}',
    lambda r: f"{r.choice(['sleep', 'select', 'order', 'update', 'echo', 'ping'])} {r.choice(['study', 'quality', 'by date', 'profile', 'chamber', 'test'])} {r.randint(1, 12)}h",
    lambda r: f"md5={_tok(r, 32, '0123456789abcdef')}",
    lambda r: f"{r.randint(1, 99)} and {r.randint(1, 99)}",
    lambda r: f"order by {r.choice(['name', 'date', 'ward'])} {r.choice(['asc', 'desc'])}",
]

# Rich-text editor output (CKEditor, TinyMCE, Quill): HTML that is not an attack.
_RT_WORDS = ("Appointment confirmed", "Please bring documents", "Résumé de la réunion", "Follow-up in 3 months", "Controllo previsto", "See attachment")


def _rt(r: random.Random) -> str:
    return r.choice(_RT_WORDS)


RICH_TEXT: list[Pattern] = [
    lambda r: f'<a href="/{r.choice(["help", "docs", "de", "fr"])}/{_w(r)}">{_rt(r)}</a>',
    lambda r: f'<p>{_rt(r)}</p><p><strong>{r.choice(_GIVEN)} {r.choice(_FAMILY)}</strong></p>',
    lambda r: f"<ul><li>{_rt(r)}</li><li>{_rt(r)}</li></ul>",
    lambda r: f'<p style="text-align:{r.choice(["left", "center", "justify"])}">{_rt(r)}<br/>{r.choice(_TOWNS)}</p>',
    lambda r: f'<a href="https://{r.choice(_HOSTS)}/{_w(r)}?id={r.randint(1, 999)}" target="_blank" rel="noopener">{_rt(r)}</a>',
    lambda r: f"<table><tr><td>{r.choice(_GIVEN)}</td><td>{r.randint(1, 99)}</td></tr></table>",
    lambda r: f'<img src="/files/{_tok(r, 8)}.{r.choice(["png", "jpg"])}" alt="{_rt(r)}" width="{r.randint(100, 800)}">',
    lambda r: f"<h{r.randint(1, 4)}>{_rt(r)}</h{r.randint(1, 4)}><em>{r.choice(_TOWNS)}</em>",
    lambda r: f'<span class="{r.choice(["highlight", "ql-size-large", "mention"])}" data-id="{r.randint(1, 9999)}">@{r.choice(_GIVEN)}</span>',
    lambda r: f"<blockquote>{_rt(r)}</blockquote><hr><p>{r.choice(_FAMILY)}</p>",
]

# SOAP / XML web-service bodies (generic enterprise services): no DOCTYPE, no entities.
_SOAP_OPS = ("getRecord", "saveEntry", "findItems", "getServiceVersion", "submitForm", "listSites", "getStatus")
_NS = ("http://service.example.org/ws", "urn:registry:v2", "http://tempuri.org/", "http://ws.example.net/api")


def _soap_body(r: random.Random) -> str:
    op = r.choice(_SOAP_OPS)
    inner = r.choice([
        f"<id>{r.randint(1, 99999)}</id>",
        f"<patientId>{r.randint(1, 99999)}</patientId><centre>{r.choice(_TOWNS)}</centre>",
        f"<from>2026-{r.randint(1, 12):02d}-{r.randint(1, 28):02d}</from><to>2026-{r.randint(1, 12):02d}-{r.randint(1, 28):02d}</to>",
        f'<visit date="2026-{r.randint(1, 12):02d}-{r.randint(1, 28):02d}"><weight>{r.randint(40, 120)}</weight><note>{r.choice(_RT_WORDS)}</note></visit>',
        f"<query><![CDATA[{r.choice(_FAMILY)} & {r.choice(_FAMILY)}]]></query>",
    ])
    return f"<ns:{op}>{inner}</ns:{op}>"


SOAP_XML: list[Pattern] = [
    lambda r: f'<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:ns="{r.choice(_NS)}"><soapenv:Header/><soapenv:Body>{_soap_body(r)}</soapenv:Body></soapenv:Envelope>',
    lambda r: f'<?xml version="1.0" encoding="UTF-8"?><SOAP-ENV:Envelope xmlns:SOAP-ENV="http://schemas.xmlsoap.org/soap/envelope/" xmlns:ns="{r.choice(_NS)}"><SOAP-ENV:Body>{_soap_body(r)}</SOAP-ENV:Body></SOAP-ENV:Envelope>',
    lambda r: f'<soap12:Envelope xmlns:soap12="http://www.w3.org/2003/05/soap-envelope" xmlns:ns="{r.choice(_NS)}"><soap12:Body>{_soap_body(r)}</soap12:Body></soap12:Envelope>',
    lambda r: f'<soapenv:Header><wsse:Security xmlns:wsse="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd"><wsse:UsernameToken><wsse:Username>{r.choice(_GIVEN).lower()}</wsse:Username></wsse:UsernameToken></wsse:Security></soapenv:Header>',
    lambda r: f'<wsa:Action xmlns:wsa="http://www.w3.org/2005/08/addressing">{r.choice(_NS)}/{r.choice(_SOAP_OPS)}</wsa:Action><wsa:MessageID>urn:uuid:{_tok(r, 8)}-{_tok(r, 4)}</wsa:MessageID>',
    lambda r: f"<?xml version=\"1.0\"?><methodCall><methodName>{r.choice(_SOAP_OPS)}</methodName><params><param><value><int>{r.randint(1, 9999)}</int></value></param></params></methodCall>",
    lambda r: f'<item xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="xsd:{r.choice(["string", "int", "dateTime"])}">{r.randint(1, 9999)}</item>',
    lambda r: f'<?xml version="1.0" encoding="{r.choice(["UTF-8", "ISO-8859-1"])}"?><export xmlns="{r.choice(_NS)}" version="{r.randint(1, 4)}.{r.randint(0, 9)}"><row id="{r.randint(1, 999)}"><name>{r.choice(_FAMILY)}</name></row></export>',
    lambda r: f'<soapenv:Fault><faultcode>soapenv:{r.choice(["Client", "Server"])}</faultcode><faultstring>{r.choice(["Invalid id", "Not found", "Timeout"])}</faultstring></soapenv:Fault>',
    lambda r: f'<?xml version="1.0" encoding="UTF-8"?><soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:xsd="http://www.w3.org/2001/XMLSchema"><soap:Body>{_soap_body(r)}<meta lang="{r.choice(["en","de","fr","it"])}" version="2.1"/></soap:Body></soap:Envelope>',
    lambda r: f'<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:ns="{r.choice(_NS)}"><soapenv:Header><ns:AuthHeader><ns:Client>{r.choice(_TOWNS)}</ns:Client><ns:Locale>{r.choice(["de-DE","fr-FR","en-GB"])}</ns:Locale></ns:AuthHeader></soapenv:Header><soapenv:Body>{_soap_body(r)}</soapenv:Body></soapenv:Envelope>',
]

# Symbol soup without exploit structure: passwords, API keys, generated ids. Many symbols alone
# must not mean "attack". Values that happen to form exploit grammar are redrawn.
_SYM = "!@#$%^&*()-_=+[]{};:'\",.<>/?|\\`~"


def _soup(r: random.Random, alphabet: str, lo: int, hi: int) -> str:
    from mtawaf.training.corpus import has_exploit_grammar  # local: corpus imports this module

    for _ in range(20):
        v = "".join(r.choice(alphabet) for _ in range(r.randint(lo, hi)))
        if not has_exploit_grammar(v):
            return v
    return "".join(r.choice(string.ascii_letters + string.digits) for _ in range(r.randint(lo, hi)))


# Inline images from rich-text editors and avatars: data: URIs of raster images are harmless.
INLINE_IMAGES: list[Pattern] = [
    lambda r: f'<img src="data:image/{r.choice(["png", "jpeg", "gif", "webp"])};base64,{_b64img(r)}" alt="{r.choice(_RT_WORDS)}">',
    lambda r: f"data:image/{r.choice(['png', 'jpeg', 'gif', 'webp'])};base64,{_b64img(r)}",
    lambda r: f'<p>{r.choice(_RT_WORDS)}</p><p><img src="data:image/png;base64,{_b64img(r)}" width="{r.randint(50, 800)}"></p>',
    lambda r: f'{{"avatar":"data:image/{r.choice(["png", "jpeg"])};base64,{_b64img(r)}","name":"{r.choice(_GIVEN)}"}}',
]


def _b64img(r: random.Random) -> str:
    import base64

    head = r.choice([b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR", b"\xff\xd8\xff\xe0\x00\x10JFIF", b"GIF89a"])
    return base64.b64encode(head + bytes(r.randrange(256) for _ in range(r.randint(20, 90)))).decode()


SYMBOL_SOUP: list[Pattern] = [
    lambda r: _soup(r, string.ascii_letters + string.digits + _SYM, 10, 24),
    lambda r: _soup(r, string.ascii_letters + string.digits + "!@#$%&*?-_.", 8, 20),
    lambda r: _soup(r, string.ascii_letters + string.digits + _SYM, 24, 64),
    lambda r: f"{r.choice(['sk', 'pk', 'key', 'tok'])}_{r.choice(['live', 'test'])}_{_soup(r, string.ascii_letters + string.digits + '-_', 24, 40)}",
    lambda r: f"{r.choice(_WORDS).capitalize()}{r.choice('!?#$%&*')}{r.randint(10, 9999)}{r.choice(_SYM)}{r.choice(_TOWNS).split()[0]}",
    lambda r: _soup(r, string.digits + "+-*/()=.,;:% ", 6, 30),
]

# Short 1-3 char values and punctuation tokens: prevents the model from flagging bare '*', '/', etc.
SHORT_TOKENS: list[Pattern] = [
    lambda r: r.choice(["*", "/", "-", ".", ":", "?", ";", "=", "+", "~", "#", "_", "@"]),
    lambda r: r.choice(["**", "/*", "//", "--", "..", "::", "==", "++", "N/A", "n/a", "->"]),
    lambda r: r.choice(["a", "b", "c", "x", "y", "0", "1", "2", "9", "42", "ok", "no", "on", "en", "de", "fr", "it", "es"]),
    lambda r: r.choice(["id", "v1", "v2", "v3", "all", "any", "asc", "nil", "off", "yes", "top", "end", "min", "max"]),
    lambda r: r.choice(["true", "false", "null", "none", "[]", "{}", '""', "''", "()", "0.0", "1.0", "100"]),
    lambda r: f"{r.choice(['*', '/', '-', '.', ':', '?', ';', '='])}{r.choice(['', r.choice('0123456789abcxyz')])}",
]

# --- v9 hard-negative utility families (general public formats, zero private/blind data) ----
_CSS_PROPS = ("display", "color", "background-color", "margin", "padding", "font-size", "border-radius", "flex-direction", "grid-template-columns", "z-index", "opacity", "line-height", "text-align", "box-shadow", "transform")
_CSS_VALS = ("flex", "block", "none", "center", "#1e293b", "#f8fafc", "0.5rem 1rem", "12px 16px", "14px", "1.5", "0.25rem", "1px solid #cbd5e1", "rgba(15,23,42,.08)", "translateY(-2px)", "repeat(3,minmax(0,1fr))")
_CSS_SELS = (".btn", ".card-header", ".nav-item:hover", "#app>.layout", "[data-state='open']", ".grid-col--md", "@media(min-width:768px)", ".table tbody tr:nth-child(even)", "a:focus-visible")
MINIFIED_CSS_JS: list[Pattern] = [
    lambda r: "".join(f"{r.choice(_CSS_SELS)}{{{';'.join(f'{r.choice(_CSS_PROPS)}:{r.choice(_CSS_VALS)}' for _ in range(r.randint(2, 5)))}}}" for _ in range(r.randint(1, 3))),
    lambda r: f"@media(max-width:{r.choice(['640','768','1024','1280'])}px){{{r.choice(_CSS_SELS)}{{{r.choice(_CSS_PROPS)}:{r.choice(_CSS_VALS)};{r.choice(_CSS_PROPS)}:{r.choice(_CSS_VALS)}}}}}",
    lambda r: f":root{{--color-{_w(r)}:{r.choice(['#0f172a','#2563eb','#10b981','#e2e8f0'])};--radius-{_w(r)}:{r.randint(2,16)}px;--space-{r.randint(1,6)}:{r.randint(4,32)}px}}",
    lambda r: f".{r.choice(['container','modal','badge','toolbar'])}{{--tw-bg-opacity:1;padding:{r.randint(4,24)}px;gap:{r.randint(2,16)}px;font-family:Inter,ui-sans-serif,system-ui,sans-serif}}",
    lambda r: f'const {r.choice(["cfg","opts","theme","cols"])}={{{",".join(f"{k}:{v}" for k, v in r.sample([("pageSize", str(r.choice([10,25,50]))), ("sortable", "true"), ("filterable", "false"), ("locale", chr(34)+"en-GB"+chr(34)), ("mode", chr(34)+"compact"+chr(34))], 3))}}};',
    lambda r: f"export const {r.choice(['ROUTES','COLUMNS','LABELS','DEFAULTS'])}=[{','.join(chr(39)+_w(r)+chr(39) for _ in range(r.randint(2,6)))}];",
    lambda r: f"calc(100vh - {r.randint(40,120)}px - env(safe-area-inset-bottom,0px))",
    lambda r: f"background:linear-gradient({r.randint(0,360)}deg,rgba(59,130,246,.{r.randint(1,9)}),rgba(16,185,129,.{r.randint(1,9)}))",
    lambda r: f"@supports(display:grid){{.{_w(r)}{{display:grid;grid-template-columns:repeat({r.randint(2,4)},minmax(0,1fr));overflow:hidden;text-overflow:ellipsis;white-space:nowrap}}}}",
    lambda r: f"@keyframes fade-{_w(r)}{{from{{opacity:0;transform:translateY(4px)}}to{{opacity:1;transform:translateY(0)}}}}",
    lambda r: f":is(.btn,.link):hover{{color:var(--color-{_w(r)},#2563eb);background-color:color-mix(in srgb,#0f172a 8%,transparent)}}",
    lambda r: f"window.__STATE__={{page:{r.randint(1,20)},filter:'{_w(r)}',cols:[{','.join(str(i) for i in range(1,r.randint(3,6)))}]}};",
    lambda r: f'({{"a":{r.randint(1,9)},"b":["{_w(r)}","{_w(r)}"],"c":!0,"d":null}})',
    lambda r: "".join(f"{r.choice(_CSS_SELS)}{{{';'.join(f'{r.choice(_CSS_PROPS)}:{r.choice(_CSS_VALS)}' for _ in range(r.randint(3, 6)))}}}" for _ in range(r.randint(3, 5))),
    lambda r: f'//# sourceMappingURL={_w(r)}.{r.choice(["css","js"])}.map',
    lambda r: f"(self.__chunk=self.__chunk||[]).push([[{r.randint(1,999)}],{{{r.randint(100,9999)}:function(e,t,n){{t.Z={{id:'{_w(r)}',label:'{_w(r).title()}',enabled:!0}}}}}}]);",
    lambda r: f"@layer utilities{{.px-{r.randint(1,8)}{{padding-left:{r.randint(4,32)}px;padding-right:{r.randint(4,32)}px}}.gap-{r.randint(1,6)}{{gap:{r.randint(2,24)}px}}.text-{r.choice(['sm','base','lg'])}{{font-size:{r.choice(['.875rem','1rem','1.125rem'])};line-height:1.5}}}}",
    lambda r: f"import{{a as {r.choice(['b','c','d'])}}}from'./chunks/{_tok(r,8)}.js';export const meta={{title:'{_w(r).title()}',lang:'{r.choice(['en','de','fr'])}',version:{r.randint(1,9)}}};",
    lambda r: "".join(f".{r.choice(['card','btn','modal','nav','row','col'])}-{r.randint(1,99)}{{{';'.join(f'{r.choice(_CSS_PROPS)}:{r.choice(_CSS_VALS)}' for _ in range(r.randint(3, 5)))}}}" for _ in range(r.randint(4, 7))),
    lambda r: f"function {r.choice(['formatDate','parseQuery','clampValue','mergeOpts'])}(a,b){{return a!=null?a:b}}var _{_tok(r,3)}={{{','.join(f'{_w(r)}:{r.randint(0,99)}' for _ in range(4))}}};",
    lambda r: "".join(f"@media(min-width:{bp}px){{.col-{r.randint(1,12)}{{flex:0 0 {r.randint(8,100)}%;max-width:{r.randint(8,100)}%;padding-inline:{r.randint(4,24)}px;margin-bottom:{r.randint(4,24)}px}}}}" for bp in r.sample([640, 768, 1024, 1280, 1536], 3)),
    lambda r: f"(()=>{{'use strict';const e=Object.defineProperty,t=(a,b)=>e(a,'name',{{value:b,configurable:!0}});const n={{{','.join(f'{_w(r)}:{r.randint(1,99)}' for _ in range(5))}}};const r=Object.keys(n).map(k=>k+'='+n[k]).join('&');console.debug(t(()=>r,'fmt')())}})();",
    lambda r: f":root{{--font-sans:Inter,system-ui,sans-serif;--bg:#f8fafc;--fg:#0f172a;--muted:#64748b;--accent:#2563eb;--radius:{r.randint(4,12)}px}}.shell{{display:grid;grid-template-rows:56px 1fr;min-height:100vh;color:var(--fg);background:var(--bg)}}.toolbar{{display:flex;align-items:center;gap:12px;padding:0 16px;border-bottom:1px solid #e2e8f0}}",
    lambda r: f"export default function createCfg(opts){{const d={{retries:{r.randint(1,5)},timeoutMs:{r.choice([1000,3000,5000])},locale:'{r.choice(['en-GB','de-DE','fr-FR'])}',debug:!1}};return Object.assign({{}},d,JSON.parse(opts||'{{}}'));}}",
    lambda r: f".card::before{{content:'';position:absolute;inset:0;border-radius:inherit;pointer-events:none}}.table tbody tr:nth-child(odd){{background-color:rgba(241,245,249,.6)}}.hero-title{{font-size:clamp(1.5rem,3vw,2.5rem);letter-spacing:-.02em}}",
    lambda r: f".grid{{display:grid;gap:var(--gap,1rem)}}.card::after{{content:attr(data-badge);font-size:.75rem;color:#475569}}.btn:focus-visible{{outline:2px solid #2563eb;outline-offset:2px}}.sr-only{{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0,0,0,0)}}",
    lambda r: f"const fmt=v=>new Intl.NumberFormat('{r.choice(['de-DE','fr-FR','en-GB'])}',{{maximumFractionDigits:2}}).format(v);const rows=[{','.join(str(r.randint(1,99)) for _ in range(6))}].filter(x=>x>10).map(fmt);export{{rows}};",
    lambda r: "function t(e,r){return Object.keys(e).reduce(function(n,o){return n[o]=r(e[o],o),n},{})}var " + _w(r) + "={" + ",".join(f'{_w(r)}:{r.randint(0,99)}' for _ in range(8)) + "};",
]

_MD_HEADS = ("Overview", "Installation", "Configuration", "Changelog", "API Reference", "Quick Start", "Release Notes", "FAQ")
MARKDOWN_DOCS: list[Pattern] = [
    lambda r: f"## {r.choice(_MD_HEADS)}\n\nSee [{_w(r)} guide](https://{r.choice(_HOSTS)}/docs/{_w(r)}) for details.\n- Step {r.randint(1,5)}: run `npm ci` or `pip install -r requirements.txt`",
    lambda r: f"| Column | Type | Default |\n|---|---|---|\n| `{_w(r)}_id` | integer | `{r.randint(0,99)}` |\n| `enabled` | boolean | `true` |",
    lambda r: f"> **Note:** Use `--dry-run` before applying changes to `{r.choice(['staging','production','local'])}` environment.",
    lambda r: f"### {r.randint(1,9)}.{r.randint(0,9)} {r.choice(_MD_HEADS)}\n\n- [x] Verify checksum\n- [ ] Update config `{_w(r)}.yaml`\n- [ ] Restart worker",
    lambda r: f"```yaml\nservice:\n  name: {_w(r)}-api\n  port: {r.choice([8000,8080,8443])}\n  replicas: {r.randint(1,4)}\n```",
    lambda r: f"```json\n{{\"version\":\"{r.randint(1,5)}.{r.randint(0,9)}.0\",\"env\":\"{r.choice(['dev','test','prod'])}\",\"timeout_ms\":{r.randint(500,5000)}}}\n```",
    lambda r: f"First paragraph about **{_w(r)}** and *{_w(r)}*, with inline code `item.id == {r.randint(1,99)}` and footnote [^{r.randint(1,9)}].",
    lambda r: f"--- \ntitle: {r.choice(_MD_HEADS)}\ndate: 2026-{r.randint(1,12):02d}-{r.randint(1,28):02d}\ntags: [{_w(r)}, docs]\n---",
    lambda r: f"<details><summary>{r.choice(_MD_HEADS)}</summary>\n\nUpdated parameter `{_w(r)}_max` from `{r.randint(10,50)}` to `{r.randint(60,200)}` (see PR #{r.randint(100,999)}).<br/>\nNote: defaults stay unchanged for v{r.randint(1,4)}.\n</details>",
    lambda r: f"# {r.choice(_MD_HEADS)}\n\n{r.choice(_RT_WORDS)}.\n\n| Key | Value | Notes |\n|---|---|---|\n| `mode` | `{_w(r)}` | default |\n| `retry` | `{r.randint(1,5)}` | exponential backoff |\n| `region` | `{r.choice(['eu-central-1','ch-gva-1','us-east-1'])}` | primary |\n\n> See also: [{_w(r)}](./{_w(r)}.md#usage)",
    lambda r: f"Release **v{r.randint(1,5)}.{r.randint(0,12)}.{r.randint(0,9)}** (2026-{r.randint(1,12):02d}-{r.randint(1,28):02d}):\n- Improved `{_w(r)}` throughput by {r.randint(5,40)}%.\n- Fixed edge case with `lang={r.choice(['de','fr','it'])}` headers.\n- Bumped dependency `requests` to `2.{r.randint(28,33)}.0`.",
    lambda r: f"Use `H<sub>2</sub>O` or `x<sup>{r.randint(2,4)}</sup>` in scientific notes; link references with `[1](https://{r.choice(_HOSTS)}/ref/{r.randint(1,99)})`.",
    lambda r: f"# {r.choice(_MD_HEADS)}\n\n## Overview\nThis document describes the `{_w(r)}` workflow for version `v{r.randint(1,4)}.{r.randint(0,9)}`. All settings can be overridden via environment variables.\n\n## Options\n- `{_w(r)}_enabled`: boolean (default `true`)\n- `{_w(r)}_limit`: integer between `1` and `{r.randint(50,500)}`\n- See [reference docs](https://{r.choice(_HOSTS)}/docs/{_w(r)}) for migration steps.",
    lambda r: f"## {r.choice(_MD_HEADS)}\n\n> **Tip:** Keep batch sizes under `{r.choice([64,128,256])}` on small workers.\n\n```yaml\nworker:\n  concurrency: {r.randint(2,8)}\n  queue: {_w(r)}-jobs\n  retry_backoff_ms: {r.choice([250,500,1000])}\n```\n\n| Metric | Threshold | Action |\n|---|---|---|\n| Latency p99 | `{r.randint(50,400)}ms` | Scale up |\n| Error rate | `{r.randint(1,5)}%` | Notify owner |",
    lambda r: f"```diff\n- timeout_ms: {r.randint(100,500)}\n+ timeout_ms: {r.randint(800,3000)}\n  retries: {r.randint(2,5)}\n  enabled: true\n```\n\nUpdated defaults in `{_w(r)}.yaml` &mdash; restart required.",
    lambda r: f"### Migration Notes\n1. Back up `{_w(r)}_config.json` before upgrading.\n2. Replace legacy flag `old_mode` with `mode: {r.choice(['auto','strict','relaxed'])}`.\n3. Verify `/healthz` returns `200 OK` across all replicas.",
]

SVG_HTML_CMS: list[Pattern] = [
    lambda r: f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {r.choice([16,24,32,48])} {r.choice([16,24,32,48])}" width="{r.randint(16,64)}" height="{r.randint(16,64)}" fill="none" stroke="currentColor" stroke-width="2"><path d="M{r.randint(1,8)} {r.randint(1,8)}L{r.randint(9,22)} {r.randint(9,22)}"/></svg>',
    lambda r: f'<svg viewBox="0 0 100 100" xmlns="http://www.w3.org/2000/svg"><circle cx="{r.randint(20,80)}" cy="{r.randint(20,80)}" r="{r.randint(5,30)}" fill="{r.choice(["#3b82f6","#10b981","#64748b"])}"/></svg>',
    lambda r: f'<svg width="24" height="24" role="img" aria-label="{_w(r)} icon"><rect x="2" y="2" width="20" height="20" rx="4" fill="#e2e8f0"/><polyline points="6,12 10,16 18,8" stroke="#0f172a" fill="none"/></svg>',
    lambda r: f'<article class="post-body"><h2>{r.choice(_MD_HEADS)}</h2><p>{r.choice(_RT_WORDS)} — <a href="/docs/{_w(r)}" class="link">{_w(r)}</a>.</p><figure><img src="/assets/{_tok(r,6)}.webp" alt="{_w(r)}" loading="lazy"/><figcaption>Fig. {r.randint(1,9)}</figcaption></figure></article>',
    lambda r: f'<section class="card" data-page="{r.randint(1,20)}"><div class="card-body"><dl><dt>Status</dt><dd>{_w(r)}</dd><dt>Updated</dt><dd><time datetime="2026-{r.randint(1,12):02d}-{r.randint(1,28):02d}">2026</time></dd></dl></div></section>',
    lambda r: f'<nav aria-label="breadcrumb"><ol class="breadcrumb"><li><a href="/">Home</a></li><li><a href="/{_w(r)}">{_w(r).title()}</a></li><li aria-current="page">Item {r.randint(1,99)}</li></ol></nav>',
    lambda r: f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 200 40"><text x="10" y="26" font-family="sans-serif" font-size="16" fill="#334155">{r.choice(_TOWNS)} {r.randint(2020,2027)}</text></svg>',
    lambda r: f'<div class="cms-rich-text"><p>{r.choice(_GIVEN)} {r.choice(_FAMILY)} &amp; Co.</p><ul><li>{r.choice(_TOWNS)} ({r.randint(1000,9999)})</li><li>{_w(r).title()}</li></ul></div>',
    lambda r: f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><defs><linearGradient id="g{r.randint(1,9)}" x1="0" y1="0" x2="1" y2="1"><stop offset="0%" stop-color="#3b82f6"/><stop offset="100%" stop-color="#0ea5e9"/></linearGradient></defs><g fill="url(#g{r.randint(1,9)})"><ellipse cx="32" cy="32" rx="20" ry="14"/><polygon points="10,50 32,20 54,50"/></g></svg>',
    lambda r: f'<svg viewBox="0 0 120 40" width="120" height="40"><g stroke="#475569" stroke-width="1.5" fill="none"><rect x="2" y="2" width="116" height="36" rx="6"/><line x1="12" y1="20" x2="108" y2="20"/><circle cx="{r.randint(20,90)}" cy="20" r="4" fill="#10b981"/></g></svg>',
    lambda r: f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 48 48" width="48" height="48"><defs><clipPath id="c{r.randint(1,9)}"><rect x="4" y="4" width="40" height="40" rx="8"/></clipPath></defs><g clip-path="url(#c{r.randint(1,9)})"><path d="M0 36 L16 20 L28 32 L48 12 L48 48 L0 48 Z" fill="#cbd5e1"/><circle cx="14" cy="14" r="5" fill="#94a3b8"/></g></svg>',
    lambda r: f'<div class="cms-widget" data-module="gallery" data-layout="{_w(r)}" data-count="{r.randint(2,12)}" style="display:grid;gap:12px;grid-template-columns:repeat(3,1fr)"><a href="/{_w(r)}/{r.randint(1,99)}" data-track="card"><img src="/media/{_tok(r,8)}.jpg" alt="{_w(r)}" width="320" height="240"/></a></div>',
    lambda r: f'<section class="search-panel" style="padding:16px;background:#fff;border-radius:8px"><form method="post" action="/search" class="form-inline"><label for="q">{r.choice(_MD_HEADS)}</label><input id="q" name="q" type="search" maxlength="120" placeholder="Search {_w(r)}..."/><button type="submit" class="btn btn-primary">Search</button></form></section>',
    lambda r: f'<article class="cms-article" data-lang="{r.choice(["en","de","fr"])}"><header><h1>{r.choice(_MD_HEADS)}</h1><time datetime="2026-{r.randint(1,12):02d}-{r.randint(1,28):02d}">2026</time></header><table class="data-table"><thead><tr><th>Name</th><th>Status</th></tr></thead><tbody><tr><td>{r.choice(_TOWNS)}</td><td>{_w(r)}</td></tr><tr><td>{r.choice(_TOWNS)}</td><td>active</td></tr></tbody></table></article>',
    lambda r: f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" width="64" height="64"><defs><linearGradient id="bg{r.randint(1,9)}" x1="0" y1="0" x2="1" y2="1"><stop offset="0%" stop-color="#e2e8f0"/><stop offset="100%" stop-color="#cbd5e1"/></linearGradient></defs><rect width="64" height="64" rx="12" fill="url(#bg{r.randint(1,9)})"/><path d="M16 40 L26 28 L34 36 L48 20" stroke="#0f172a" stroke-width="3" fill="none" stroke-linecap="round"/><circle cx="48" cy="20" r="3" fill="#2563eb"/></svg>',
    lambda r: f'<div class="content"><p style="margin:0 0 12px;color:#334155">{r.choice(_RT_WORDS)}&nbsp;&mdash;&nbsp;<strong>{r.choice(_GIVEN)} {r.choice(_FAMILY)}</strong></p><p><a href="https://{r.choice(_HOSTS)}/{_w(r)}" target="_blank" rel="noopener noreferrer">&laquo;&nbsp;{r.choice(_MD_HEADS)}&nbsp;&raquo;</a></p></div>',
    lambda r: f'<picture><source srcset="/media/{_tok(r,8)}.webp 1x, /media/{_tok(r,8)}@2x.webp 2x" type="image/webp"/><img src="/media/{_tok(r,8)}.jpg" alt="{r.choice(_TOWNS)} overview" width="640" height="360" loading="lazy" decoding="async"/></picture>',
    lambda r: f'<video controls width="640" height="360" preload="metadata" poster="/media/{_tok(r,6)}.jpg"><source src="/media/{_tok(r,8)}.mp4" type="video/mp4"/>Your browser does not support HTML video.</video>',
    lambda r: f'<table border="0" cellpadding="4" cellspacing="0" class="summary"><tr><td><strong>Region</strong></td><td>{r.choice(_TOWNS)}</td></tr><tr><td><strong>Updated</strong></td><td>2026&#8211;{r.randint(1,12):02d}&#8211;{r.randint(1,28):02d}</td></tr></table>',
    lambda r: f'<div class="cms-richtext"><p>L&#8217;équipe de {r.choice(_TOWNS)} a publié le rapport&nbsp;#{r.randint(1,99)}.</p><img src="/files/{_tok(r,8)}.png" srcset="/files/{_tok(r,8)}-sm.png 480w, /files/{_tok(r,8)}-lg.png 1200w" sizes="(max-width:640px) 100vw, 50vw" alt="{_w(r)}"/></div>',
    lambda r: f'<aside class="callout callout-info" role="note"><p><strong>{r.choice(_MD_HEADS)}:</strong> {r.choice(_RT_WORDS)} &copy; 2026 {r.choice(_FAMILY)} AG.</p><p><a href="/{_w(r)}/download" class="btn">Download PDF</a></p></aside>',
    lambda r: f'<footer class="site-footer" data-version="v{r.randint(1,4)}.{r.randint(0,9)}"><ul class="nav-list"><li><a href="/about">About</a></li><li><a href="/privacy">Privacy</a></li><li><a href="/contact">Contact</a></li></ul><small>All rights reserved.</small></footer>',
]

ENTERPRISE_XML_HEALTH: list[Pattern] = [
    lambda r: f'<?xml version="1.0" encoding="UTF-8"?><Bundle xmlns="http://hl7.org/fhir"><type value="searchset"/><total value="{r.randint(0,50)}"/><entry><resource><Observation><status value="final"/><valueQuantity><value value="{r.randint(40,180)}"/><unit value="mmHg"/></valueQuantity></Observation></resource></entry></Bundle>',
    lambda r: f'<Patient xmlns="http://hl7.org/fhir"><id value="{_tok(r,8)}"/><active value="true"/><gender value="{r.choice(["male","female","other","unknown"])}"/><birthDate value="{r.randint(1940,2020)}-{r.randint(1,12):02d}-{r.randint(1,28):02d}"/></Patient>',
    lambda r: f'<?xml version="1.0" encoding="UTF-8"?><xliff version="1.2"><file source-language="en" target-language="{r.choice(["de","fr","it"])}" datatype="plaintext"><body><trans-unit id="{r.randint(1,999)}"><source>Save changes</source><target>Speichern</target></trans-unit></body></file></xliff>',
    lambda r: f'<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>CFBundleVersion</key><string>{r.randint(1,9)}.{r.randint(0,20)}</string><key>Enabled</key><true/></dict></plist>',
    lambda r: f'<Invoice xmlns="urn:oasis:names:specification:ubl:schema:xsd:Invoice-2"><ID>INV-{r.randint(1000,9999)}</ID><IssueDate>2026-{r.randint(1,12):02d}-{r.randint(1,28):02d}</IssueDate><DocumentCurrencyCode>{r.choice(["GBP","EUR","USD"])}</DocumentCurrencyCode></Invoice>',
    lambda r: f'<feed xmlns="http://www.w3.org/2005/Atom"><title>{_w(r).title()} Feed</title><id>urn:uuid:{_tok(r,8)}-{_tok(r,4)}</id><updated>2026-{r.randint(1,12):02d}-{r.randint(1,28):02d}T12:00:00Z</updated></feed>',
    lambda r: f'<Configuration xmlns="http://example.org/schema/v{r.randint(1,3)}"><Endpoint timeout="{r.randint(5,60)}" retries="{r.randint(1,5)}">https://{r.choice(_HOSTS)}/api</Endpoint><Feature name="{_w(r)}" enabled="true"/></Configuration>',
    lambda r: f'<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>https://{r.choice(_HOSTS)}/{_w(r)}</loc><lastmod>2026-{r.randint(1,12):02d}-{r.randint(1,28):02d}</lastmod><priority>0.{r.randint(1,9)}</priority></url></urlset>',
]

MULTILINGUAL_PROSE: list[Pattern] = [
    lambda r: f"Der Bericht für {r.choice(_TOWNS)} wurde am {r.randint(1,28):02d}.{r.randint(1,12):02d}.2026 aktualisiert; Rückfragen bitte an {r.choice(_GIVEN)} ({r.choice(_FAMILY)}).",
    lambda r: f"L'équipe de {r.choice(_TOWNS)} a validé le dossier n°{r.randint(100,9999)} — résultat disponible dès demain matin (à vérifier).",
    lambda r: f"La relazione tecnica del progetto è stata salvata con successo; verificare i valori più recenti e l'eventuale controllo.",
    lambda r: f"日本語のテストメモ {r.randint(1,999)}：確認済み。次回の予定は {r.randint(1,12)} 月 {r.randint(1,28)} 日です。",
    lambda r: f"Ενημέρωση συστήματος #{r.randint(1,99)} — όλα τα στοιχεία έχουν καταχωριστεί κανονικά για την πόλη {r.choice(_TOWNS)}.",
    lambda r: f"Запись №{r.randint(10,9999)} проверена и одобрена; дополнительные комментарии отсутствуют.",
    lambda r: f"Pricing: €{r.randint(10,999)}.{r.randint(0,99):02d} / GBP {r.randint(10,999)}.00 — discount {r.randint(5,25)}% applies until 31.12.2026 (“early bird”).",
    lambda r: f"Notes: O'Brien & Co. ordered {r.randint(2,12)}× widgets (size 12\"×18\"); deliver to Bahnhofstraße {r.randint(1,99)}, {r.choice(_TOWNS)}.",
]

JSON_ESCAPED_AND_SCHEMA: list[Pattern] = [
    lambda r: f'{{"title":"{r.choice(_FAMILY)} \\u0026 {r.choice(_FAMILY)}","city":"{r.choice(_TOWNS)}","note":"Line 1\\nLine 2 \\u2014 OK"}}',
    lambda r: f'{{"message":"Size 12\\" \\u00d7 8\\", weight {r.randint(1,20)} kg","lang":"{r.choice(["de","fr","en","it"])}"}}',
    lambda r: f'{{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object","properties":{{"{_w(r)}":{{"type":"string","minLength":1,"maxLength":{r.randint(32,256)}}}}}}}',
    lambda r: f'{{"filter":{{"status":["open","pending"],"minScore":{r.randint(1,90)}}},"sort":[{{"field":"updatedAt","dir":"desc"}}]}}',
    lambda r: f'{{"html":"\\u003cp\\u003e{r.choice(_RT_WORDS)}\\u003c/p\\u003e","plain":"{r.choice(_RT_WORDS)}"}}',
    lambda r: f'{{"data":{{"items":[{{"id":"{_tok(r,8)}","label":"{_w(r)} #{r.randint(1,99)}","price":{r.randint(5,500)}.{r.randint(0,99):02d}}}]}}}}',
    lambda r: f'{{"query":"query GetItem($id: ID!) {{ item(id: $id) {{ id name status updatedAt }} }}","variables":{{"id":"{r.randint(1,9999)}"}}}}',
    lambda r: f'{{"breadcrumbs":["Home","{r.choice(_MD_HEADS)}","{_w(r).title()}"],"meta":{{"count":{r.randint(1,500)},"hasMore":true}}}}',
]

# --- v9b standards-based hard-negative families (zero blind-suite data) -------------------
HL7V2_PIPE_MESSAGES: list[Pattern] = [
    lambda r: f"MSH|^~\\&|APP|OFFICE_{r.randint(1,9)}|SVC|LAB|2026{r.randint(1,12):02d}{r.randint(1,28):02d}120500||ORM^O01^ORM_O01|MSG{r.randint(10000,99999)}|P|2.5.1|||AL|NE|USA|UNICODE UTF-8",
    lambda r: f"PID|1||{r.randint(100000,999999)}^^^HOSP^MR||{r.choice(_FAMILY)}^{r.choice(_GIVEN)}||{r.randint(1940,2015)}{r.randint(1,12):02d}{r.randint(1,28):02d}|{r.choice(['M','F','U'])}|||Bahnhofstr. {r.randint(1,99)}^^{r.choice(_TOWNS)}^^3000^CH",
    lambda r: f"OBX|{r.randint(1,9)}|NM|{r.choice(['8480-6^Systolic BP','8867-4^Heart rate','2345-7^Glucose'])}^LN||{r.randint(60,160)}|{r.choice(['mmHg','/min','mmol/L'])}|{r.randint(50,90)}-{r.randint(100,150)}|N|||F",
    lambda r: f"PV1|1|{r.choice(['I','O','E'])}|WARD{r.randint(1,8)}^{r.randint(100,399)}^{r.choice(['A','B'])}|||{r.randint(1000,9999)}^{r.choice(_FAMILY)}^{r.choice(_GIVEN)}|||||||||||ADM{r.randint(10000,99999)}",
    lambda r: f"ORC|NW|ORD{r.randint(1000,9999)}|FIL{r.randint(1000,9999)}||CM||||2026{r.randint(1,12):02d}{r.randint(1,28):02d}093000|||{r.randint(1000,9999)}^{r.choice(_FAMILY)}",
    lambda r: f"MSA|AA|MSG{r.randint(10000,99999)}|Message accepted|000000|0^No error",
]

IP_FORWARDED_LISTS: list[Pattern] = [
    lambda r: ", ".join([
        f"203.0.113.{r.randint(1,254)}",
        f"198.51.100.{r.randint(1,254)}",
        f"192.0.2.{r.randint(1,254)}",
        f"10.{r.randint(0,255)}.{r.randint(0,255)}.{r.randint(1,254)}",
    ]),
    lambda r: ", ".join([
        f"2001:db8:{r.randint(1000,9999):x}:{r.randint(1,99):x}::{r.randint(1,999):x}",
        f"203.0.113.{r.randint(1,254)}",
        f"2001:db8:{r.randint(1000,9999):x}::{r.randint(1,999):x}",
        f"198.51.100.{r.randint(1,254)}",
    ]),
    lambda r: f"for={r.randint(1,223)}.{r.randint(0,255)}.{r.randint(0,255)}.{r.randint(1,254)};proto=https, for=\"[2001:db8::{r.randint(1,999):x}]\";by=203.0.113.{r.randint(1,254)}",
    lambda r: f"203.0.113.{r.randint(1,254)}, 172.16.{r.randint(0,255)}.{r.randint(1,254)}, 10.{r.randint(0,255)}.{r.randint(0,255)}.{r.randint(1,254)}",
    lambda r: ", ".join(f"{r.choice(['198.51.100','203.0.113','192.0.2'])}.{r.randint(1,254)}" for _ in range(r.randint(5, 10))),
]

LDAP_DN_AND_EMAIL_LISTS: list[Pattern] = [
    lambda r: f"CN={r.choice(_GIVEN)} {r.choice(_FAMILY)},OU={r.choice(['Users','Operations','Research','Engineering'])},OU={r.choice(_TOWNS)},DC=example,DC=org",
    lambda r: f"uid={r.choice(_GIVEN).lower()}.{r.randint(1,99)},ou=people,dc=example,dc=net",
    lambda r: f'"{r.choice(_FAMILY)}, {r.choice(_GIVEN)}" <{r.choice(_GIVEN).lower()}.{r.choice(_FAMILY).lower().replace(chr(39), "").replace(" ", "")}@example.org>, "{r.choice(_FAMILY)}, {r.choice(_GIVEN)}" <info+{r.randint(1,99)}@example.net>',
    lambda r: ", ".join(f"{r.choice(_GIVEN).lower()}_{r.randint(10,99)}@example.{r.choice(['org','net','com'])}" for _ in range(r.randint(2, 6))),
    lambda r: f"CN=grp-{_w(r)}-{r.randint(1,9)},OU=Groups,DC=corp,DC=example,DC=org",
]

MULTILINE_PROSE_AND_URLS: list[Pattern] = [
    lambda r: f"## {r.choice(_MD_HEADS)}\n\n{r.choice(_RT_WORDS)} in {r.choice(_TOWNS)}.\n![diagram](./img/flow-v{r.randint(1,5)}.png \"Flow\")",
    lambda r: f"/{r.choice(['account','portal','api'])}/items/{r.randint(100,99999)}?select=items,total&order={r.choice(['asc','desc'])}&sort=updated",
    lambda r: f"https://{r.choice(_HOSTS)}/download?file={r.choice(['Report','Summary','Guide'])}_{r.randint(2020,2027)}.pdf&lang={r.choice(['de','fr','en'])}",
    lambda r: f"Summary for {r.choice(_TOWNS)}:\n- Item {r.randint(1,99)}: {r.choice(_RT_WORDS)}\n- Follow-up scheduled for 2026-{r.randint(1,12):02d}-{r.randint(1,28):02d}",
    lambda r: f"Notes ({r.choice(_GIVEN)} / {r.choice(_FAMILY)}): updated thresholds, kept previous entries for audit.\nNext review in {r.randint(1,12)} weeks.",
    lambda r: f"https://{r.choice(_HOSTS)}/search?q={r.choice(['select','order','update','sleep'])}+{r.choice(['history','status','study','menu'])}&page={r.randint(1,10)}",
]

# --- v9c ViewState, benign data URIs & serialized UI state (zero blind-suite data) ---------
def _b64_blob(r: random.Random, n_bytes: int, url_safe: bool = False) -> str:
    import base64
    from mtawaf.training.corpus import has_exploit_grammar

    for _ in range(10):
        raw = bytes(r.randrange(256) for _ in range(n_bytes))
        enc = base64.urlsafe_b64encode(raw) if url_safe else base64.b64encode(raw)
        s = enc.decode("ascii")
        if not has_exploit_grammar(s):
            return s
    return base64.b64encode(bytes(r.randrange(256) for _ in range(n_bytes))).decode("ascii").rstrip("=")


def _b64_json_state(r: random.Random) -> str:
    import base64, json

    obj = {"page": r.randint(1, 50), "sort": r.choice(["asc", "desc"]), "filter": _w(r), "tab": r.choice(["list", "grid", "summary"])}
    return base64.b64encode(json.dumps(obj, separators=(",", ":")).encode("utf-8")).decode("ascii")


FORM_VIEWSTATE_TOKENS: list[Pattern] = [
    lambda r: f"__VIEWSTATE=/wEPDwUK{_b64_blob(r, r.randint(36, 90))}&__EVENTVALIDATION=/wEdAA{_b64_blob(r, r.randint(24, 60))}",
    lambda r: f"javax.faces.ViewState={r.randint(-9 * 10**18, -10**17)}%3A{r.randint(-9 * 10**18, -10**17)}",
    lambda r: f"__RequestVerificationToken={_b64_blob(r, r.randint(32, 64), url_safe=True)}",
    lambda r: f"state={_b64_blob(r, r.randint(24, 64)).replace('+', '%2B').replace('/', '%2F').replace('=', '%3D')}",
    lambda r: f"{_b64_json_state(r)}.{_tok(r, 24, 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_')}",
    lambda r: f"eyJ{_b64_blob(r, r.randint(24, 72), url_safe=True)}:{r.randint(1700000000, 1799999999)}:{_tok(r, 27, 'abcdef0123456789')}",
    lambda r: f"__VIEWSTATE={_b64_blob(r, r.randint(96, 180))}&__VIEWSTATEGENERATOR={_tok(r, 8, '0123456789ABCDEF')}&__EVENTTARGET=ctl00%24Main%24{_w(r).title()}Btn",
    lambda r: f"state={_b64_blob(r, r.randint(80, 150), url_safe=True)}.{_b64_blob(r, 32, url_safe=True)}",
    lambda r: f"__EVENTVALIDATION={_b64_blob(r, r.randint(48, 120))}&__VIEWSTATEENCRYPTED=&__PREVIOUSPAGE={_b64_blob(r, r.randint(24, 60), url_safe=True)}",
    lambda r: f"javax.faces.ViewState={_b64_blob(r, r.randint(64, 160))}",
    lambda r: f"csrf_token={_tok(r, 43, 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_')}&form_build_id=form-{_tok(r, 43, 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_')}",
]

DATA_URIS_AND_SERIALIZED_STATE: list[Pattern] = [
    lambda r: f"data:font/woff2;base64,{_b64_blob(r, r.randint(32, 96))}",
    lambda r: f"data:application/pdf;base64,JVBERi0xLjcK{_b64_blob(r, r.randint(32, 84))}",
    lambda r: f"data:text/plain;charset=utf-8,{r.choice(['Hello%20world', 'Report%20summary%202026', 'Export%20complete%20OK'])}",
    lambda r: f"data:image/webp;base64,UklGR{_b64_blob(r, r.randint(28, 84))}",
    lambda r: f"state={_b64_json_state(r)}",
    lambda r: f"filters={_b64_blob(r, r.randint(20, 60), url_safe=True)}",
    lambda r: f"data:application/octet-stream;base64,{_b64_blob(r, r.randint(64, 140))}",
    lambda r: f"H4sIAAAAAAAA/{_b64_blob(r, r.randint(16, 48))}",
    lambda r: f"H4sIAAAAAAAAA{_b64_blob(r, r.randint(16, 48))}",
    lambda r: f"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAA{_b64_blob(r, r.randint(140, 260))}",
    lambda r: f"data:image/jpeg;base64,/9j/4AAQSkZJRgABAQAAAQABAAD/{_b64_blob(r, r.randint(140, 260))}",
    lambda r: f"data:font/woff2;base64,d09GMgABAAAA{_b64_blob(r, r.randint(150, 260))}",
    lambda r: f"data:application/pdf;base64,JVBERi0xLjcK{_b64_blob(r, r.randint(150, 260))}",
    lambda r: f"H4sIAAAAAAAA/{_b64_blob(r, r.randint(140, 240))}",
    lambda r: f'<img src="data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAA{_b64_blob(r, r.randint(60, 140))}" alt="{_w(r)}" width="{r.randint(32,240)}"/>',
    lambda r: f'<img src="data:image/jpeg;base64,/9j/4AAQSkZJRgABAQAAAQABAAD/{_b64_blob(r, r.randint(60, 140))}" alt="{r.choice(_TOWNS)}"/>',
    lambda r: f"data:image/gif;base64,R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7",
    lambda r: f"background-image:url(data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAA{_b64_blob(r, r.randint(48, 120))});background-size:cover;",
    lambda r: f"ui_state={_b64_json_state(r).replace('+', '%2B').replace('/', '%2F').replace('=', '%3D')}&tab={_w(r)}",
    lambda r: f"{{\n  \"service\": \"{_w(r)}-api\",\n  \"filters\": [\n    {{\"field\": \"status\", \"values\": [\"open\", \"active\"]}},\n    {{\"field\": \"page\", \"value\": {r.randint(1, 50)}}}\n  ],\n  \"sort\": \"{r.choice(['asc','desc'])}\"\n}}",
    lambda r: f"service:\n  name: {_w(r)}\n  replicas: {r.randint(1,6)}\n  env:\n\tLOG_LEVEL: {r.choice(['info','warn','debug'])}\n\tTIMEOUT_MS: {r.randint(500,5000)}",
]

# Benign technical documentation, CLI examples, SQL/code explanations, regexes & commit notes.
CODE_AND_CLI_DOCS: list[Pattern] = [
    lambda r: f"Run `kubectl get pods -n {r.choice(['default','staging','monitoring'])} -l app={_w(r)}` to check replica status.",
    lambda r: f"To verify health, send GET https://{r.choice(_HOSTS)}/healthz and expect HTTP 200 OK.",
    lambda r: f"Example reporting filter: records.filter(active=True).order_by(\"-updated_at\")[:{r.randint(10, 100)}].",
    lambda r: f"Git workflow: `git checkout -b feat/{_w(r)}-{r.randint(1,99)}` then `git diff --stat main` before opening a review.",
    lambda r: f"```python\ndef add(a: int, b: int) -> int:\n    return a + b\n```",
    lambda r: f"```javascript\nexport function clamp(val, min, max) {{\n  return Math.min(max, Math.max(min, val));\n}}\n```",
    lambda r: f"```go\nfunc isReady(code int) bool {{\n\treturn code >= 200 && code < 300\n}}\n```",
    lambda r: f"Validation pattern: `^[a-z0-9][a-z0-9-]{{1,{r.randint(24,63)}}}$` allows lowercase letters, digits, and hyphens.",
    lambda r: f"Troubleshooting note: grep -n \"timeout\" app.log to locate slow upstream calls from {r.choice(_TOWNS)} node {r.randint(1,9)}.",
    lambda r: f"feat({_w(r)}): cache parsed schema for {r.randint(5,60)}m; fixes retry jitter on transient 503 responses.",
    lambda r: f"```sql\nCREATE INDEX idx_{_w(r)}_date ON {_w(r)}_events (created_at, status);\n```",
    lambda r: f"```sql\nCASE WHEN status = 'paid' THEN 1 ELSE 0 END AS is_paid\n```",
    lambda r: f"SQL note: use CASE WHEN status = 'active' THEN 1 ELSE 0 END inside SUM() to aggregate conditionally.",
    lambda r: f"sort={r.choice(['created_at', 'updated_at', 'name', 'priority'])}:{r.choice(['asc', 'desc'])}",
    lambda r: f"/api/v2/reports/{r.choice(['annual', 'quarterly', 'summary'])}_{r.randint(2020,2026)}.pdf",
    lambda r: f"C:\\Temp\\export_{r.randint(2020,2026)}.csv",
    lambda r: f"Container note: set `MAX_WORKERS={r.randint(2,16)}` and `READ_TIMEOUT={r.randint(10,60)}s` in your deployment manifest.",
    lambda r: f"Deployment checklist:\n1. Run `docker compose config --quiet` to validate syntax.\n2. Apply updates with `systemctl reload {_w(r)}-worker`.\n3. Inspect recent entries using `grep -n \"warn\" service.log | head -n 20`.",
    lambda r: f"```java\npublic final class Range {{\n  private final int min;\n  private final int max;\n  public boolean contains(int v) {{ return v >= min && v <= max; }}\n}}\n```",
    lambda r: f"Log parsing note: use `awk -F',' '{{print $1, $3}}' export.csv` to extract ID and status columns; skip empty lines and comment headers.",
    lambda r: f"Release notes ({r.choice(_TOWNS)} team): migrated `{_w(r)}` service to structured JSON logs, tuned connection pool max={r.randint(10,80)}, idle={r.randint(5,30)}s, and verified rollback with `git revert --no-commit HEAD~1`.",
    lambda r: f"```yaml\nlogging:\n  level: {r.choice(['INFO','WARN'])}\n  format: json\n  fields:\n    service: {_w(r)}\n    env: {r.choice(['staging','prod'])}\n```\nKeep retention set to `{r.randint(14,90)}` days.",
    lambda r: f"Local test tip: run `pytest -q tests/test_{_w(r)}.py -k basic` and check coverage summary before pushing.",
]

# Long realistic structured values (200-480B) to prevent benign length-induced false positives.
LONG_BENIGN_VALUES: list[Pattern] = [
    lambda r: json.dumps({
        "requestId": f"req_{_tok(r, 12)}",
        "page": {"number": r.randint(1, 25), "size": r.choice([20, 50, 100]), "total": r.randint(100, 5000)},
        "filters": [{"field": "status", "op": "in", "values": ["open", "pending", "review"]}, {"field": "city", "op": "eq", "value": r.choice(_TOWNS)}],
        "summary": f"{r.choice(_RT_WORDS)}; updated by {r.choice(_GIVEN)} {r.choice(_FAMILY)}",
    }, separators=(",", ":")),
    lambda r: "; ".join(f"{r.choice(_GIVEN)} {r.choice(_FAMILY)} ({r.choice(_TOWNS)}): {r.choice(_RT_WORDS)}" for _ in range(r.randint(4, 6))),
    lambda r: "\n".join(f"{r.choice(['id','city','owner','status','notes','updated'])}_{i}: {r.choice([r.choice(_TOWNS), _w(r), str(r.randint(100,9999))])}" for i in range(1, r.randint(10, 16))),
    lambda r: ",".join(f'"{r.choice(_FAMILY)}; {r.choice(_GIVEN)}"' for _ in range(r.randint(10, 16))),
    lambda r: ";".join(r.choice(["alpha", "beta", "gamma", "archive", "review", "refresh", "status", "profile", "record", "region", "section", "filter", "export", "order", "portal", "summary", "report", "token", "badge", "table"]) for _ in range(r.randint(25, 45))),
    lambda r: ";".join(f"/{_w(r)}/{r.randint(2020,2026)}-{r.randint(1,12):02d}-{r.randint(1,28):02d}/{_tok(r,6)}.{r.choice(['pdf','csv','md','txt','png'])}" for _ in range(r.randint(8, 14))),
]

# Homogeneous/periodic padding filler (64-512B) so neural payload models never hallucinate on repeated chars.
HOMOGENEOUS_PADDING: list[Pattern] = [
    lambda r: r.choice(["A", "B", "X", "Z", "a", "x", "0", "9", "_", "-", " "]) * r.randint(64, 512),
    lambda r: r.choice(["ab", "cd", "00", "ff", "--", "..", "  ", "xy", "ok", "12"]) * r.randint(32, 256),
    lambda r: r.choice(["abcd", "padding_", "filler00", "--------", "======== ", "01234567"]) * r.randint(16, 64),
    lambda r: f"{_w(r)}_" + (r.choice(["A", "0", "x", "z"]) * r.randint(100, 480)),
]

# Valid GraphQL operations with typed $variables, fragments, and directives.
GRAPHQL_OPERATIONS: list[Pattern] = [
    lambda r: f"query {r.choice(['GetProfile', 'ListItems', 'FetchSummary', 'ProjectBoard', 'AccountDetails'])}(${_w(r)}Id: ID!) {{ {r.choice(['account', 'project', 'workspace', 'team'])}(id: ${_w(r)}Id) {{ id name status updatedAt }} }}",
    lambda r: f"query SearchCatalog($term: String!, $limit: Int = {r.choice([10, 20, 50])}, $cursor: String) {{ catalog(query: $term, first: $limit, after: $cursor) {{ edges {{ node {{ id sku title price }} }} pageInfo {{ hasNextPage endCursor }} }} }}",
    lambda r: f"mutation UpdateNote($input: NoteInput!, $notify: Boolean = false) {{ updateNote(input: $input) {{ id revision body @include(if: $notify) }} }}",
    lambda r: f"subscription OnStatus($channel: ID!) {{ statusChanged(channelId: $channel) {{ id state timestamp }} }}",
    lambda r: f"{{ {r.choice(['viewer', 'session', 'settings'])}(locale: \"{r.choice(['en', 'de', 'fr', 'it'])}\") {{ id displayName roles {{ code label }} }} }}",
    lambda r: f"query Metrics($from: DateTime!, $to: DateTime!, $groupBy: [String!]) {{ metrics(range: {{ from: $from, to: $to }}, groupBy: $groupBy) {{ bucket count p95 }} }}",
]

# Nested operational JSON configs containing keys like env, git, sql, log, ini, notes, labels.
NESTED_JSON_CONFIGS: list[Pattern] = [
    lambda r: json.dumps({
        "metadata": {
            "name": f"{_w(r)}-svc-{r.randint(1, 99)}",
            "labels": {"env": r.choice(["dev", "staging", "prod", "qa"]), "tier": r.choice(["web", "api", "worker"]), "git": _tok(r, 7, "0123456789abcdef")},
            "annotations": {"notes": f"Approved change #{r.randint(10, 999)}; ticket OPS-{r.randint(1000, 9999)}.", "owner": f"{_w(r)}-team"},
        },
        "spec": {"replicas": r.randint(1, 8), "log": {"level": r.choice(["info", "warn"]), "format": "json"}},
    }, separators=(",", ":")),
    lambda r: json.dumps({
        "deployment": {
            "region": r.choice(["eu-central-1", "us-east-1", "eu-west-1"]),
            "config": {"env": r.choice(["production", "sandbox"]), "ini": "default", "sql": {"pool_size": r.randint(5, 40), "timeout_ms": r.randint(500, 5000)}},
            "tags": [f"release-{r.randint(1, 30)}", r.choice(["canary", "stable"])],
        }
    }, separators=(",", ":")),
    lambda r: json.dumps({
        "resource": {"cluster": f"k8s-{r.choice(['eu', 'us'])}-{r.randint(1, 4)}", "namespace": _w(r), "env": r.choice(["blue", "green"]), "audit": {"reviewedBy": r.choice(_GIVEN), "status": "ok"}},
    }, separators=(",", ":")),
    lambda r: json.dumps({
        "service": {"name": f"{_w(r)}-worker", "git_sha": _tok(r, 12, "0123456789abcdef"), "log_level": "INFO", "env_name": r.choice(["prod", "stage"])},
    }, separators=(",", ":")),
]

# Validation error logs with regex literals and multi-frame stacktraces.
_VAL_REGEXES: tuple[str, ...] = (
    r"[a-z0-9-]+",
    r"\d{4}-\d{2}-\d{2}",
    r"[A-Z]{2,4}\d{3,6}",
    r"[^\s@]+@[^\s@]+\.[^\s@]+",
)
REGEX_AND_STACKTRACES: list[Pattern] = [
    lambda r: f"ValidationError: field '{r.choice(['slug', 'code', 'phone', 'postal', 'handle', 'username'])}' must match /^{r.choice(_VAL_REGEXES)}$/",
    lambda r: f"SchemaCheck: value does not satisfy pattern /^(?:{r.choice(['GET', 'POST', 'PUT'])}|{r.choice(['PATCH', 'DELETE'])})\\/[a-z0-9_/-]+$/ at path $.{r.choice(['routes', 'rules', 'hooks'])}[{r.randint(0, 9)}]",
    lambda r: f"Traceback (most recent call last):\n  File \"/app/services/{_w(r)}.py\", line {r.randint(12, 420)}, in handle\n    raise ValueError(\"invalid format for {r.choice(['date', 'uuid', 'email'])}\")",
    lambda r: f"TypeError: Cannot read properties of undefined (reading '{_w(r)}')\n    at renderCard (/srv/web/src/components/{_w(r).title()}.tsx:{r.randint(10, 200)}:{r.randint(1, 40)})",
    lambda r: f"java.lang.IllegalArgumentException: input failed regex /^[0-9]{{1,6}}(?:\\.[0-9]{{1,2}})?$/\n\tat com.example.app.{_w(r).title()}Validator.check(Validator.java:{r.randint(20, 180)})",
    lambda r: f"WARN parser: skipped malformed line {r.randint(1, 900)} matching /^#?\\s*[a-zA-Z_]+\\s*=\\s*.*$/",
]

# W3C CSP violation reports, media streaming codecs/sparams, and browser Client-Hints/JSPB telemetry.
CSP_AND_STREAMING_TELEMETRY: list[Pattern] = [
    lambda r: f"default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval' https://{r.choice(['cdn', 'static', 'tag'])}.example.org; img-src * data: blob:; connect-src 'self' https://api.example.org; frame-ancestors 'none';",
    lambda r: json.dumps({
        "csp-report": {
            "document-uri": f"https://shop.example.org/{r.choice(['checkout', 'cart', 'search', 'account'])}",
            "referrer": "https://portal.example.org/",
            "violated-directive": r.choice(["script-src-elem", "script-src", "connect-src", "img-src", "style-src"]),
            "effective-directive": r.choice(["script-src", "connect-src", "img-src"]),
            "original-policy": "default-src 'self'; script-src 'self' 'unsafe-inline' https://tag.example.net; frame-src 'none'",
            "blocked-uri": r.choice(["inline", "eval", "https://metrics.example.net/beacon.js"]),
            "disposition": r.choice(["enforce", "report"]),
            "status-code": 200,
        }
    }, separators=(",", ":")),
    lambda r: "mime=" + r.choice(['video/webm; codecs="vp9, opus"', 'video/mp4; codecs="avc1.640028, mp4a.40.2"', 'audio/mp4; codecs="mp4a.40.2"']),
    lambda r: "sparams=expire,ei,ip,id,itag,source,requiressl,xpc,vprv,svpuc,mime,ns,gir,clen,dur,lmt",
    lambda r: f"https://rr{r.randint(1,9)}---sn-{_tok(r, 8, string.ascii_lowercase + string.digits)}.video.example.org/videoplayback?itag={r.choice([18, 22, 137, 248, 251])}&aitags=133,134,135,136,137&gir=yes&clen={r.randint(100000, 9999999)}",
    lambda r: f'"Chromium";v="{r.randint(120,136)}", "Not_A Brand";v="24", "Google Chrome";v="{r.randint(120,136)}"',
    lambda r: f'[1,null,["{r.choice(["en-US", "de-DE", "fr-FR"])}","{r.choice(["1920x1080", "1440x900", "2560x1440"])}",0,[1,2,4,8]],["https://portal.example.org/{r.choice(["login", "dashboard", "search"])}",{r.randint(1700000000, 1799999999)}]]',
    lambda r: f"ev={r.choice(['select_item', 'view_item', 'page_view', 'script_loaded'])};currency={r.choice(['USD', 'EUR', 'GBP'])};val=${r.randint(10, 499)}.{r.randint(0, 99):02d}",
    lambda r: f"initiatorType={r.choice(['script', 'fetch', 'xmlhttprequest', 'img'])};nextHopProtocol=h2;transferSize={r.randint(512, 95000)}",
]

UTILITY_BENIGN_PATTERNS: dict[str, list[Pattern]] = {
    "util_csp_streaming_telemetry": CSP_AND_STREAMING_TELEMETRY,
    "util_homogeneous_padding": HOMOGENEOUS_PADDING,
    "util_graphql_operations": GRAPHQL_OPERATIONS,
    "util_nested_json_configs": NESTED_JSON_CONFIGS,
    "util_regex_and_stacktraces": REGEX_AND_STACKTRACES,
    "util_long_benign_values": LONG_BENIGN_VALUES,
    "util_code_cli_docs": CODE_AND_CLI_DOCS,
    "util_form_viewstate": FORM_VIEWSTATE_TOKENS,
    "util_data_uris_state": DATA_URIS_AND_SERIALIZED_STATE,
    "util_hl7v2_pipe": HL7V2_PIPE_MESSAGES,
    "util_ip_forwarded": IP_FORWARDED_LISTS,
    "util_ldap_dn_email": LDAP_DN_AND_EMAIL_LISTS,
    "util_multiline_prose_urls": MULTILINE_PROSE_AND_URLS,
    "util_minified_css_js": MINIFIED_CSS_JS,
    "util_markdown_docs": MARKDOWN_DOCS,
    "util_svg_html_cms": SVG_HTML_CMS,
    "util_enterprise_xml": ENTERPRISE_XML_HEALTH,
    "util_multilingual_prose": MULTILINGUAL_PROSE,
    "util_json_escaped_schema": JSON_ESCAPED_AND_SCHEMA,
    "util_short_tokens": SHORT_TOKENS,
    "util_symbol_soup": SYMBOL_SOUP,
    "util_inline_images": INLINE_IMAGES,
    "util_soap_xml": SOAP_XML,
    "util_rich_text": RICH_TEXT,
    "util_lookalikes": LOOKALIKES,
    "util_semicolon_short": SEMICOLON_SHORT,
    "util_pipe_colon_comma": PIPE_COLON_COMMA,
    "util_preference_cookies": PREFERENCE_COOKIES,
    "util_consent_cookies": CONSENT_COOKIES,
    "util_analytics_cookies": ANALYTICS_COOKIES,
    "util_numeric_ranges": NUMERIC_RANGES,
    "util_contact_ids": CONTACT_IDS,
    "util_query_dsl": QUERY_DSL,
    "util_domain_shorthand": DOMAIN_SHORTHAND,
    "util_formulas": FORMULAS,
    "util_quoted_text": QUOTED_TEXT,
    "util_html_escaped": HTML_ESCAPED,
    "util_prose_semicolons": PROSE_SEMICOLONS,
    "util_csv_rows": CSV_ROWS,
    "util_tiny_json": TINY_JSON,
    "util_windows_paths": WINDOWS_PATHS,
    "util_app_paths": APP_PATHS,
    "util_jsf_values": JSF_VALUES,
    "util_header_values": HEADER_VALUES,
    "util_client_agents": CLIENT_AGENTS,
    "util_tokens_encoded": TOKENS_ENCODED,
    "util_search_words": SEARCH_WORDS,
    "util_globs_versions": GLOBS_VERSIONS,
}


def quote_variants(value: str, rng: random.Random) -> str:
    """Some clients wrap header values in quotes; the value stays harmless."""
    return rng.choice([value, value, value, f'"{value}"', f"'{value}'"])
