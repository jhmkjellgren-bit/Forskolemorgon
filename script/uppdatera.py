"""Förskolemorgon: hämtar väder, Unikum-mejl och matsedel och skriver en krypterad docs/data.json.

Körs av GitHub Actions. Hemligheter läses från miljövariabler:
  GMAIL_ADRESS, GMAIL_APPLOSENORD  – det separata Gmail-kontot (applösenord)
  SIDANS_LOSENORD                  – lösenordet du skriver in på morgonskärmen
  BARN                             – t.ex. "Ella=Tryggheten Rosa;Nils=Viljan Gul"
  ANTHROPIC_API_KEY  (valfri)      – AI-sammanfattning av Unikum-inlägg
  SKOLMATEN_TOKEN    (valfri)      – client token från skolmaten.se
  SKOLMATEN_SKOLA    (valfri)      – t.ex. "forskolan-klavavagen"
  NAMNSDAGAR         (valfri)      – namn att bevaka, t.ex. "Anna, Erik, Maja"
"""
import base64
import datetime as dt
import email
import email.policy
import html
import imaplib
import json
import os
import re
import secrets
import sys
import urllib.parse
import urllib.request
from email.utils import parsedate_to_datetime
from pathlib import Path
from zoneinfo import ZoneInfo

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

ROT = Path(__file__).resolve().parent.parent
TZ = ZoneInfo("Europe/Stockholm")
PBKDF2_ITER = 250_000
VECKODAGAR = ["måndag", "tisdag", "onsdag", "torsdag", "fredag", "lördag", "söndag"]
MANADER = ["januari", "februari", "mars", "april", "maj", "juni", "juli",
           "augusti", "september", "oktober", "november", "december"]


def logg(*a):
    print(*a, file=sys.stderr)


# ---------- Vilken dag gäller skärmen? ----------
def maldag(nu):
    """Före kl 12 en vardag: idag. Annars nästa vardag."""
    d = nu.date()
    if nu.weekday() < 5 and nu.hour < 12:
        return d, "Idag"
    d += dt.timedelta(days=1)
    while d.weekday() >= 5:
        d += dt.timedelta(days=1)
    return d, ("Imorgon" if d == nu.date() + dt.timedelta(days=1) else "")


def dagtext(d, etikett):
    dagnamn = f"{VECKODAGAR[d.weekday()]} {d.day} {MANADER[d.month - 1]}"
    return f"{etikett} · {dagnamn}" if etikett else dagnamn.capitalize()


# ---------- Väder från SMHI ----------
def hamta_json(url, headers=None, timeout=30):
    req = urllib.request.Request(url, headers={"User-Agent": "forskolemorgon/1.0", **(headers or {})})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8"))


def tolka_smhi(svar):
    """Returnerar lista av (utc-tid, {t, p, w, s}). Klarar både snow1g- och pmp3g-format."""
    ut = []
    for rad in svar.get("timeSeries", []):
        tid = rad.get("time") or rad.get("validTime")
        if not tid:
            continue
        t = dt.datetime.fromisoformat(tid.replace("Z", "+00:00"))
        if isinstance(rad.get("data"), dict):  # snow1g
            d = rad["data"]
            v = {"t": d.get("air_temperature"), "p": d.get("precipitation_amount_mean", 0),
                 "w": d.get("wind_speed"), "s": d.get("symbol_code"),
                 "d": d.get("wind_from_direction"), "g": d.get("wind_speed_of_gust")}
        else:  # pmp3g
            p = {x["name"]: x["values"][0] for x in rad.get("parameters", [])}
            v = {"t": p.get("t"), "p": p.get("pmean", 0), "w": p.get("ws"), "s": p.get("Wsymb2"),
                 "d": p.get("wd"), "g": p.get("gust")}
        if v["t"] is None:
            continue
        ut.append((t, v))
    return ut


def hamta_vader(lat, lon, dag):
    urls = [
        f"https://opendata-download-metfcst.smhi.se/api/category/snow1g/version/1/geotype/point/lon/{lon}/lat/{lat}/data.json",
        f"https://opendata-download-metfcst.smhi.se/api/category/pmp3g/version/2/geotype/point/lon/{lon}/lat/{lat}/data.json",
    ]
    for url in urls:
        try:
            serie = tolka_smhi(hamta_json(url))
            if serie:
                break
        except Exception as e:  # noqa: BLE001
            logg("SMHI misslyckades:", url.split("/category/")[1].split("/")[0], e)
    else:
        return None
    timmar = []
    for t, v in serie:
        lok = t.astimezone(TZ)
        if lok.date() == dag and 6 <= lok.hour <= 19:
            timmar.append({"h": lok.hour, "t": round(float(v["t"]), 1), "p": round(float(v["p"] or 0), 1),
                           "w": round(float(v["w"] or 0), 1), "s": int(v["s"] or 0),
                           "d": None if v.get("d") is None else int(float(v["d"])),
                           "g": None if v.get("g") is None else round(float(v["g"]), 1)})
    return timmar or None


# ---------- Unikum-mejl från Gmail ----------
def text_ur_mejl(msg):
    t = texter_ur_mejl(msg)
    return t[0] if t else ""


def texter_ur_mejl(msg):
    """Mejlets text, först som vanlig text och sedan omgjord från HTML (Unikum skickar båda)."""
    ut = []
    del_text = msg.get_body(preferencelist=("plain",))
    if del_text is not None:
        try:
            ut.append(del_text.get_content())
        except Exception:  # noqa: BLE001
            pass
    del_html = msg.get_body(preferencelist=("html",))
    if del_html is not None:
        try:
            ut.append(_html_till_text(del_html.get_content()))
        except Exception:  # noqa: BLE001
            pass
    return [t for t in ut if t and t.strip()]


def _html_till_text(h):
    h = re.sub(r"(?is)<(script|style).*?</\1>", "", h)
    h = re.sub(r"(?i)<br\s*/?>|</?(p|div|tr|td|th|li|ul|ol|table|tbody|section|article|header|footer|h\d)\b[^>]*>", "\n", h)
    t = html.unescape(re.sub(r"<[^>]+>", "", h))
    return t.replace("\xa0", " ").replace("\u200b", "")


MAN_ALLA = {"jan": 1, "feb": 2, "mar": 3, "apr": 4, "may": 5, "maj": 5, "jun": 6, "jul": 7, "aug": 8,
            "sep": 9, "oct": 10, "okt": 10, "nov": 11, "dec": 12}


def ursprungligt_datum(texter, fallback):
    """Vidarebefordrade mejl: hämta datumet då Unikum skickade mejlet ur raden 'Date:'/'Datum:' i texten."""
    for t in texter:
        for rad in t.split("\n")[:60]:
            m = re.match(r"\s*\*?(date|datum|skickat|sent)\*?:\s*(.+)$", rad.strip(), re.I)
            if not m:
                continue
            v = m.group(2)
            md = re.search(r"(\d{1,2})\s+([a-zåäö]{3})[a-zåäö]*\.?,?\s+(\d{4})", v, re.I) or None
            mm = re.search(r"([a-z]{3})[a-z]*\.?\s+(\d{1,2}),?\s+(\d{4})", v, re.I)
            try:
                if md and md.group(2).lower()[:3] in MAN_ALLA:
                    d = dt.date(int(md.group(3)), MAN_ALLA[md.group(2).lower()[:3]], int(md.group(1)))
                elif mm and mm.group(1).lower()[:3] in MAN_ALLA:
                    d = dt.date(int(mm.group(3)), MAN_ALLA[mm.group(1).lower()[:3]], int(mm.group(2)))
                else:
                    continue
            except ValueError:
                continue
            tm = re.search(r"(\d{1,2})[:.](\d{2})\s*(am|pm)?", v, re.I)
            h, mi = (int(tm.group(1)), int(tm.group(2))) if tm else (12, 0)
            if tm and tm.group(3):
                h = h % 12 + (12 if tm.group(3).lower() == "pm" else 0)
            ny = dt.datetime(d.year, d.month, d.day, h, mi, tzinfo=TZ)
            if ny < fallback:
                return ny
    return fallback


def _norm(t):
    return re.sub(r"\s+", " ", (t or "").replace("\xa0", " ")).strip().lower()


def tolka_unikum(rubrik, text):
    """Plockar ut grupprad och själva inlägget ur ett Unikum-mejl."""
    rader = [r.strip().lstrip(">").strip() for r in text.replace("\r", "").split("\n")]
    grupper, start = "", 0
    for i, r in enumerate(rader):
        mf = re.search(r"Från\s+.{1,80}?\s+till\s+", r)
        if mf:
            # Långa grupprader bryts ofta i vidarebefordrade mejl: ta med fortsättningen (korta rader utan meningar).
            delar, j = [r[mf.start():]], i + 1
            while (j < len(rader) and rader[j] and not re.match(r"(hej|hejsan|hallå|god ?morgon)\b", rader[j], re.I)
                   and (delar[-1].rstrip().endswith(",") or (len(rader[j]) < 60 and not re.search(r"[.!?:]", rader[j])))):
                delar.append(rader[j])
                j += 1
            grupper, start = " ".join(delar), j
            break
    if not grupper:
        # Reserv: en tidig rad som räknar upp mottagare, t.ex. "Mentor, Personal, Barn i Viljan Gul"
        for i, r in enumerate(rader[:15]):
            if re.match(r"^(från\s+\S+\s+till\s+)?((vårdnadshavare|mentor|pedagoger|personal|barn)[,\s]+)+.*\bi\b", r, re.I):
                grupper, start = r, i + 1
                break
    kropp = []
    for r in rader[start:]:
        if r.startswith("Ser inlägget konstigt ut") or r.startswith("Detta mail skickades"):
            break
        if r and r != "[bild]" and not r.startswith("[image"):
            kropp.append(r)
    if kropp and kropp[0] == rubrik:
        kropp = kropp[1:]
    return grupper, "\n".join(kropp).strip()


def barn_for(grupper, barn):
    if not grupper:
        return [b["namn"] for b in barn]
    g = _norm(grupper)
    return [b["namn"] for b in barn if _norm(b["grupp"]) and _norm(b["grupp"]) in g]


def hamta_unikum(adress, losen, barn, dagar=30):
    m = imaplib.IMAP4_SSL("imap.gmail.com")
    m.login(adress, losen)
    mapp = _allmail_mapp(m)
    typ, _ = m.select(mapp, readonly=True)
    if typ != "OK":
        mapp = "INBOX"
        m.select(mapp, readonly=True)
    logg(f"Gmail: läser mappen {mapp}")
    # Matchar både automatiskt vidarebefordrade (avsändare unikum.net) och manuellt vidarebefordrade ("via Unikum" i texten).
    # Bred sökning (även manuellt vidarebefordrade mejl där du själv står som avsändare). Skriptet sorterar ut riktiga inlägg nedan.
    typ, data = m.search(None, "X-GM-RAW", f'"unikum -filename:pdf newer_than:{dagar}d"')
    ids = data[0].split() if typ == "OK" and data and data[0] else []
    ut, utanfor, ej_inlagg = [], 0, 0
    traff_per_barn = [0] * len(barn)
    for i in ids[-40:]:
        typ, d = m.fetch(i, "(RFC822)")
        if typ != "OK":
            continue
        msg = email.message_from_bytes(d[0][1], policy=email.policy.default)
        rubrik = str(msg.get("Subject", "")).strip()
        rubrik = re.sub(r"^(fwd?|vb|fw):\s*", "", rubrik, flags=re.I)
        try:
            datum = parsedate_to_datetime(msg.get("Date")).astimezone(TZ)
        except Exception:  # noqa: BLE001
            datum = dt.datetime.now(TZ)
        texter = texter_ur_mejl(msg)
        datum = ursprungligt_datum(texter, datum)
        grupper, kropp, hur = "", "", ""
        for t in texter:  # prova vanlig text först, sedan HTML-versionen
            grupper, kropp = tolka_unikum(rubrik, t)
            if grupper:
                hur = "inlägg"
                break
        fran_unikum = "unikum.net" in str(msg.get("From", "")).lower() or any("via Unikum" in t for t in texter)
        if not grupper and fran_unikum and texter:
            # Inlägg direkt från Unikum där gruppraden inte gick att hitta: använd hela texten
            # och barnens grupper om de nämns någonstans, annars gäller det båda barnen.
            hel = max(texter, key=len)
            _, kropp = tolka_unikum(rubrik, hel)
            vem_i_text = [b_["namn"] for b_ in barn if _norm(b_["grupp"]) and _norm(b_["grupp"]) in _norm(hel)]
            grupper = " ".join(b_["grupp"] for b_ in barn if b_["namn"] in vem_i_text) or "alla"
            hur = "inlägg (utan grupprad)"
        typer = ",".join(sorted({p.get_content_type().split("/")[1] for p in msg.walk() if p.get_content_maintype() == "text"}))
        logg(f"  mejl {datum:%d/%m %H:%M} ({typer or '?'}): {hur or 'inget inlägg'}")
        if not grupper:
            ej_inlagg += 1
            continue  # nämner Unikum men är inget Unikum-inlägg
        vem = [b_["namn"] for b_ in barn] if grupper == "alla" else barn_for(grupper, barn)
        for k, b_ in enumerate(barn):
            if _norm(b_["grupp"]) in _norm(grupper):
                traff_per_barn[k] += 1
        if not vem:
            utanfor += 1
            continue  # gäller ingen av barnens grupper
        ut.append({"id": msg.get("Message-ID", str(i)), "rubrik": rubrik, "datum": datum.isoformat(),
                   "grupper": grupper, "barn": vem, "text": kropp[:9000]})
    m.logout()
    logg(f"Unikum: {len(ids)} mejl nämner Unikum senaste {dagar} dagarna, {ej_inlagg} var inga inlägg, {utanfor} gällde andra grupper, "
         f"{len(barn)} barn inlagda i BARN")
    for k, n in enumerate(traff_per_barn):
        logg(f"Unikum: barn {k + 1} i BARN – gruppen nämns i {n} mejl")
    ut.sort(key=lambda x: x["datum"], reverse=True)
    return ut


def _allmail_mapp(m):
    """Hittar Gmails 'Alla mejl'-mapp via flaggan \\All, oavsett språk på kontot."""
    try:
        typ, lst = m.list()
        for rad in lst if typ == "OK" else []:
            r = rad.decode("utf-8", "replace")
            if "\\All" in r:
                namn = r.rsplit(' "/" ', 1)[-1].strip()
                return namn if namn.startswith('"') else f'"{namn}"'
    except Exception:  # noqa: BLE001
        pass
    return "INBOX"


# ---------- AI-sammanfattning ----------
# ---------- Unikum: aktivitetstabell ----------
def forsta_mening(text):
    """Utan AI: första riktiga raden, utan hälsningsfras, max 110 tecken."""
    rader = [r.strip() for r in (text or "").split("\n") if r.strip()]
    rader = [r for r in rader if not re.fullmatch(r"(hej|hejsan|hallå|god ?morgon)\b.{0,25}[,!.]?", r, re.I)]
    t = " ".join(rader)
    t = re.sub(r"^(hej|hejsan|hallå|god ?morgon)[^,.!]{0,20}[,!.]\s*", "", t, flags=re.I)
    t = t[:1].upper() + t[1:]
    t = re.sub(r"https?://\S+", "", t).strip()
    return (t[:107] + "…") if len(t) > 110 else t


STARK = re.compile(r"\b(glöm inte|kom ihåg|bjuder in|välkomna? (till|på)|anmäl|senast|stängt|stänger|planeringsdag|"
                   r"studiedag|fotografering|föräldramöte|utvecklingssamtal)", re.I)
SVAG = re.compile(r"\b(ta med|utflykt|matsäck|ombyte|lediga?|ledighet)\b", re.I)
FRAMTID = re.compile(r"\b(imorgon|i morgon|nästa vecka|på (måndag|tisdag|onsdag|torsdag|fredag)|\d{1,2}/\d{1,2}|"
                     r"\d{1,2} (jan|feb|mar|apr|maj|jun|jul|aug|sep|okt|nov|dec))", re.I)


def paminnelser(text):
    """Utan AI: meningar som ser ut som påminnelser eller inbjudningar, starkast först."""
    meningar = re.split(r"(?<=[.!?])\s+|\n+", text or "")
    ut = []
    for m in meningar:
        m = re.sub(r"\s*[:;]-?[)D(]+\s*$", "", m.strip())  # ta bort smileys
        if not 8 < len(m) < 220:
            continue
        poang = (2 if STARK.search(m) else 0) + (1 if SVAG.search(m) and FRAMTID.search(m) else 0) + (1 if FRAMTID.search(m) else 0)
        if poang >= 2:
            ut.append((poang, m.rstrip(".!") + "."))
    return [m for _, m in sorted(ut, key=lambda x: -x[0])]


TABELL_VERSION = 2
TYPER = ("gor", "stangt", "smitta", "handelse", "info")
VECKODAG_NR = {n: i for i, n in enumerate(VECKODAGAR)}
KORT_DAG = ["mån", "tis", "ons", "tor", "fre", "lör", "sön"]


def ai_anrop(prompt, nyckel, modell, max_tokens=4000):
    """Ett anrop till Claude. Returnerar svarstexten."""
    kropp = json.dumps({"model": modell, "max_tokens": max_tokens,
                        "messages": [{"role": "user", "content": prompt}]}).encode()
    req = urllib.request.Request("https://api.anthropic.com/v1/messages", data=kropp, method="POST", headers={
        "x-api-key": nyckel, "anthropic-version": "2023-06-01", "content-type": "application/json"})
    with urllib.request.urlopen(req, timeout=90) as r:
        svar = json.loads(r.read().decode())
    if svar.get("stop_reason") == "max_tokens":
        logg("AI: svaret blev för långt och klipptes")
    return "".join(b.get("text", "") for b in svar.get("content", []))


def json_ur(text):
    return json.loads(text[text.find("{"): text.rfind("}") + 1])


# ---- Datum: koden räknar själv ut datum ur tidsuttrycket när det går ----
def los_datum(uttryck, skickat):
    """Tolkar t.ex. 'fredag den 11/12', 'på måndag och tisdag nästa vecka', '14 dec', 'imorgon'.
    Relativa uttryck räknas från dagen meddelandet skickades. Returnerar (start, slut) eller (None, None)."""
    t = (uttryck or "").lower().replace("\xa0", " ")
    if not t.strip():
        return None, None
    datum = []
    for y, mo, d in re.findall(r"(\d{4})-(\d{2})-(\d{2})", t):
        datum.append(dt.date(int(y), int(mo), int(d)))
    for d, mo in re.findall(r"\b(\d{1,2})/(\d{1,2})\b", t):
        try:
            datum.append(dt.date(_ar_for(int(mo), skickat), int(mo), int(d)))
        except ValueError:
            pass
    for d1, d2, mo in re.findall(r"\b(\d{1,2})\s*[-–]\s*(\d{1,2})\s+(jan|feb|mar|apr|maj|jun|jul|aug|sep|okt|nov|dec)", t):
        try:
            m_nr = MAN_KORT[mo]
            datum += [dt.date(_ar_for(m_nr, skickat), m_nr, int(d1)), dt.date(_ar_for(m_nr, skickat), m_nr, int(d2))]
        except (ValueError, KeyError):
            pass
    for v in re.findall(r"\b(?:vecka|v\.?)\s*(\d{1,2})\b", t):
        try:
            ar = _ar_for(int(v), skickat, vecka=True)
            datum += [dt.date.fromisocalendar(ar, int(v), 1), dt.date.fromisocalendar(ar, int(v), 5)]
        except ValueError:
            pass
    for d, mo in re.findall(r"\b(\d{1,2})(?:e|:e)?\s+(jan|feb|mar|apr|maj|jun|jul|aug|sep|okt|nov|dec)[a-zåäö]*", t):
        try:
            m_nr = MAN_KORT[mo]
            datum.append(dt.date(_ar_for(m_nr, skickat), m_nr, int(d)))
        except (ValueError, KeyError):
            pass
    if not datum:
        if re.search(r"\b(i ?dag)\b", t):
            datum.append(skickat)
        if re.search(r"\b(i ?morgon)\b", t):
            datum.append(skickat + dt.timedelta(days=1))
        dagar = re.findall(r"\b(måndag|tisdag|onsdag|torsdag|fredag|lördag|söndag)(?:en)?\b", t)
        if dagar:
            if re.search(r"nästa vecka|veckan efter", t):
                bas = skickat - dt.timedelta(days=skickat.weekday()) + dt.timedelta(days=7)
                datum += [bas + dt.timedelta(days=VECKODAG_NR[n]) for n in dagar]
            else:
                for n in dagar:  # första sådan veckodag EFTER skickat-dagen
                    steg = (VECKODAG_NR[n] - skickat.weekday()) % 7 or 7
                    datum.append(skickat + dt.timedelta(days=steg))
    if not datum:
        return None, None
    return min(datum), max(datum)


def datum_text(start, slut, dag):
    def en(d):
        if d == dag:
            return "idag"
        if d == dag + dt.timedelta(days=1):
            return "imorgon"
        return f"{KORT_DAG[d.weekday()]} {d.day}/{d.month}"
    if not start:
        return ""
    if slut and slut != start:
        if start <= dag <= slut:
            return f"pågår t.o.m. {en(slut)}"
        return f"{en(start)}–{en(slut)}"
    return en(start)


# ---- AI: plocka ut aktiviteter ur nya meddelanden (varje meddelande tolkas en gång) ----
EXTRAHERA = """Du läser inlägg från en svensk förskolas Unikum. Plocka ut det en förälder behöver veta.
För VARJE inlägg, svara med:
{"id":"...","sammanfattning":"max 90 tecken","aktiviteter":[{"aktivitet":"max 60 tecken, kort notis",
 "tidsuttryck":"EXAKT citat ur texten som säger när, eller \\"\\"","datum":"YYYY-MM-DD"|null,"slut":"YYYY-MM-DD"|null,
 "typ":"gor"|"stangt"|"smitta"|"handelse"|"info"}]}

Regler:
- Datum ska komma från texten, ALDRIG från allmänkunskap. Lucia är t.ex. inte automatiskt 13 december och Nobeldagen inte
  automatiskt 10 december – använd den dag förskolan skriver. Står ingen dag i texten: tidsuttryck "" och datum null.
- "tidsuttryck" ska vara ordagrant citerat ur texten (t.ex. "fredag den 11/12", "på måndag och tisdag nästa vecka").
- Relativa uttryck räknas från inläggets "skickat" (veckodag anges). "på torsdag"/"kommande torsdag" = första torsdagen
  efter skickat-dagen. "nästa vecka" = veckan efter den vecka inlägget skickades. Flerdagars: datum = första, slut = sista.
- typ: gor = föräldern ska göra, ta med, klä barnet särskilt eller anmäla något. stangt = stängt, planeringsdag, ändrade tider.
  smitta = sjukdom/smitta på förskolan. handelse = aktivitet eller firande utan krav (Lucia, bokcafé, utflykt).
  info = övrigt (veckobrev om vad barnen gjort).
- Ett inlägg kan ha flera aktiviteter. Veckobrev som bara berättar: en rad med typ info. Inga hälsningsfraser.
Svara ENDAST med JSON: {"inlagg":[...]}

Inlägg:
"""


def extrahera_ai(poster, nyckel, modell):
    ut = {}
    for i in range(0, len(poster), 5):  # högst 5 inlägg per anrop
        del_ = poster[i:i + 5]
        data = [{"id": x["id"], "skickat": f"{x['datum'][:10]} ({VECKODAGAR[dt.date.fromisoformat(x['datum'][:10]).weekday()]})",
                 "rubrik": x["rubrik"], "text": x["text"][:4000]} for x in del_]
        svar = json_ur(ai_anrop(EXTRAHERA + json.dumps(data, ensure_ascii=False), nyckel, modell))
        for x in svar.get("inlagg", []):
            if x.get("id"):
                ut[x["id"]] = x
    return ut


def extrahera_enkel(post):
    """Utan AI: påminnelsemeningar blir aktiviteter, datum räknas ut ur meningen."""
    pam = paminnelser(post["text"])
    if pam:
        return {"sammanfattning": pam[0][:90],
                "aktiviteter": [{"aktivitet": m[:60], "tidsuttryck": m, "datum": None, "slut": None, "typ": "gor"} for m in pam[:3]]}
    kort = forsta_mening(post["text"]) or post["rubrik"]
    return {"sammanfattning": kort[:90], "aktiviteter": [{"aktivitet": post["rubrik"][:60], "tidsuttryck": "", "datum": None,
                                                         "slut": None, "typ": "info"}]}


def till_rader(post, tolkning):
    """Gör om en tolkning till tabellrader. Koden kontrollerar datumen mot tidsuttrycket."""
    skickat = dt.date.fromisoformat(post["datum"][:10])
    rader = []
    for n, a in enumerate(tolkning.get("aktiviteter", [])[:6]):
        uttryck = str(a.get("tidsuttryck") or "")
        k_start, k_slut = los_datum(uttryck, skickat)
        try:
            ai_start = dt.date.fromisoformat(a["datum"]) if a.get("datum") else None
            ai_slut = dt.date.fromisoformat(a["slut"]) if a.get("slut") else None
        except ValueError:
            ai_start = ai_slut = None
        if k_start:
            start, slut = k_start, k_slut
            if ai_start and ai_start != k_start:
                logg(f"  datum: AI sa {ai_start}, tidsuttrycket ger {k_start} – använder {k_start}")
        elif uttryck.strip() and ai_start:
            start, slut = ai_start, ai_slut  # uttryck som koden inte kan tolka själv, t.ex. "efter jullovet"
        else:
            start = slut = None  # ingen tid i texten → inget gissat datum
        typ = a.get("typ") if a.get("typ") in TYPER else "info"
        rader.append({"rad": f"{post['id']}#{n}", "msg": post["id"], "skickat": skickat.isoformat(),
                      "rubrik": post["rubrik"], "aktivitet": str(a.get("aktivitet") or post["rubrik"])[:80],
                      "tidsuttryck": uttryck[:120], "start": start.isoformat() if start else None,
                      "slut": (slut or start).isoformat() if start else None, "typ": typ, "barn": post["barn"]})
    return rader


# ---- Prioritet: räknas av koden vid varje körning ----
def prioritera(rad, dag):
    """Returnerar (prioritet, viktig) eller None om raden inte ska till gula rutan."""
    start = dt.date.fromisoformat(rad["start"]) if rad.get("start") else None
    slut = dt.date.fromisoformat(rad["slut"]) if rad.get("slut") else start
    alder = (dag - dt.date.fromisoformat(rad["skickat"])).days
    typ = rad["typ"]
    if start and slut < dag:
        return None
    kvar = (start - dag).days if start else None
    nara = start is not None and (start <= dag <= slut or kvar <= 1)
    if nara and typ != "info":
        return 1, True
    if typ == "stangt" and start and kvar <= 14:
        return 2, kvar <= 3
    if typ == "smitta" and alder <= 5:
        return 3, alder <= 2
    if typ == "gor" and start and kvar <= 14:
        return 4, False
    if typ == "handelse" and start and kvar <= 14:
        return 5, False
    if typ == "gor" and not start and alder <= 5:
        return 6, alder <= 1
    return None


def rensa_tabell(rader, dag):
    """Släng rader som har passerat eller är gamla och odaterade."""
    kvar = []
    for r in rader:
        alder = (dag - dt.date.fromisoformat(r["skickat"])).days
        if r.get("slut") and dt.date.fromisoformat(r["slut"]) < dag:
            continue
        if not r.get("start") and alder > 14:
            continue
        if alder > 75:
            continue
        kvar.append(r)
    return kvar


STOPPORD = {"barnen", "barn", "förskolan", "kommer", "gärna", "under", "efter", "mellan", "detta", "denna",
            "dagen", "vecka", "veckan", "alla", "inför", "med", "till", "från", "påminnelse", "glöm", "inte"}


def _ordstammar(text):
    """Ord på minst 4 bokstäver, kapade till 5 tecken (Lucia/Luciafirande → 'lucia')."""
    return {w[:5] for w in re.findall(r"[a-zåäö]{4,}", (text or "").lower()) if w not in STOPPORD}


def samma_aktivitet(a, b):
    """Två rader är samma aktivitet om de gäller samma datum och delar ett betydelsebärande ord."""
    if a.get("start") != b.get("start"):
        return False
    if not a.get("start") and a["typ"] != b["typ"]:
        return False
    return bool(_ordstammar(a["aktivitet"]) & _ordstammar(b["aktivitet"]))


def utan_dubletter(rader_med_nyckel):
    """Behåller första förekomsten (listan ska redan vara sorterad med den bästa raden först)."""
    ut = []
    for nyckel_, r in rader_med_nyckel:
        if any(samma_aktivitet(r, r2) for _, r2 in ut):
            logg(f"  dubblett bortplockad: gäller {r.get('start') or '–'}, skickat {r['skickat']}")
            continue
        ut.append((nyckel_, r))
    return ut


def utan_dubblettmejl(poster):
    """Samma mejl som kommit två gånger (t.ex. vidarebefordrat och direkt) räknas en gång."""
    sett, ut = set(), []
    for p in sorted(poster, key=lambda p: p["datum"]):
        k = (_norm(p["rubrik"]), _norm(p["text"])[:300])
        if k in sett:
            continue
        sett.add(k)
        ut.append(p)
    if len(ut) != len(poster):
        logg(f"Unikum: {len(poster) - len(ut)} dubblettmejl bortplockade")
    return ut


def uppdatera_aktiviteter(poster, tillstand, dag, nyckel, modell):
    """Tolka nya meddelanden, uppdatera tabellen, ta fram gula rutans punkter och Unikum-kortets innehåll."""
    if tillstand.get("version") != TABELL_VERSION:
        tillstand = {"version": TABELL_VERSION, "tolkade": {}, "rader": [], "sammanfattning": {}}
    tolkade, rader, samm = tillstand["tolkade"], tillstand["rader"], tillstand["sammanfattning"]
    poster = utan_dubblettmejl(poster)
    nya = [p for p in poster if p["id"] not in tolkade]
    logg(f"Aktiviteter: {len(nya)} nya meddelanden att tolka, {len(poster) - len(nya)} redan tolkade")
    tolkningar = {}
    if nya and nyckel:
        try:
            tolkningar = extrahera_ai(nya, nyckel, modell)
            logg(f"AI: {len(tolkningar)} av {len(nya)} nya meddelanden tolkade")
        except Exception as e:  # noqa: BLE001
            logg("AI:", e)
    for p in nya:
        t = tolkningar.get(p["id"])
        tillfallig = t is None and bool(nyckel)  # AI-fel: enkel tolkning nu, AI försöker igen nästa körning
        t = t or extrahera_enkel(p)
        rader = [r for r in rader if r["msg"] != p["id"]] + till_rader(p, t)
        samm[p["id"]] = str(t.get("sammanfattning") or "")[:120]
        if not tillfallig:
            tolkade[p["id"]] = p["datum"][:10]
    rader = rensa_tabell(rader, dag)
    gransen = (dag - dt.timedelta(days=90)).isoformat()
    tolkade = {k: v for k, v in tolkade.items() if v >= gransen}
    samm = {k: v for k, v in samm.items() if k in tolkade}

    # Gula rutan
    kandidater = []
    for r in rader:
        pr = prioritera(r, dag)
        if pr:
            kandidater.append((pr[0], r.get("start") or "9999", -dt.date.fromisoformat(r["skickat"]).toordinal(), pr[1], r))
    kandidater.sort(key=lambda x: x[:3])
    kandidater = [k for k, _ in utan_dubletter([(k, k[4]) for k in kandidater])]
    punkter = []
    for prio, _, _, viktig, r in kandidater[:3]:
        nar = datum_text(dt.date.fromisoformat(r["start"]) if r.get("start") else None,
                         dt.date.fromisoformat(r["slut"]) if r.get("slut") else None, dag)
        akt = r["aktivitet"].rstrip(".")
        punkter.append({"text": f"{nar[:1].upper() + nar[1:]}: {akt}" if nar else akt, "viktig": viktig})
        logg(f"  gula rutan: prio {prio}, typ {r['typ']}, gäller {r.get('start') or '–'}, skickat {r['skickat']}")
    logg(f"Aktiviteter: {len(rader)} rader i tabellen, {len(kandidater)} aktuella, {len(punkter)} i gula rutan")

    # Unikum-kortet: kommande aktiviteter + senaste inläggen
    kommande = []
    typordning = {"stangt": 0, "gor": 1, "smitta": 2, "handelse": 3, "info": 4}
    daterade = sorted([r for r in rader if r.get("start")],
                      key=lambda r: (r["start"], typordning.get(r["typ"], 9), -dt.date.fromisoformat(r["skickat"]).toordinal()))
    for _, r in utan_dubletter([(None, r) for r in daterade]):
        s_ = dt.date.fromisoformat(r["start"])
        if (s_ - dag).days <= 30:
            kommande.append({"aktivitet": r["aktivitet"], "nar": datum_text(s_, dt.date.fromisoformat(r["slut"]), dag),
                             "typ": r["typ"], "barn": r["barn"]})
    senaste = []
    for p in sorted(poster, key=lambda p: p["datum"], reverse=True):
        if (dag - dt.date.fromisoformat(p["datum"][:10])).days > 7:
            continue
        typer = {r["typ"] for r in rader if r["msg"] == p["id"]}
        senaste.append({"rubrik": p["rubrik"], "kort": samm.get(p["id"]) or forsta_mening(p["text"]) or p["rubrik"],
                        "typ": "gor" if typer & {"gor", "stangt"} else "info", "barn": p["barn"],
                        "galler_datum": None, "skickat": p["datum"][:10], "tid": p["datum"]})
    ny_tillstand = {"version": TABELL_VERSION, "tolkade": tolkade, "rader": rader, "sammanfattning": samm}
    return punkter, kommande[:12], senaste[:8], ny_tillstand


# ---------- Matsedel från skolmaten.se (kräver egen client token) ----------
def hamta_matsedel(token, skola, dag):
    year, week, _ = dag.isocalendar()
    url = f"https://skolmaten.se/api/4/menu/school/{urllib.parse.quote(skola)}?year={year}&week={week}"
    svar = hamta_json(url, headers={"client-token": token, "Accept": "application/json"})
    dagar = (svar.get("WeekState") or {}).get("Days") or svar.get("Days") or []
    for d in dagar:
        if str(d.get("date", ""))[:10] == dag.isoformat():
            ratter = [m.get("name", "").strip() for m in d.get("Meals", []) if m.get("name")]
            return " / ".join(ratter) or None
    logg("Matsedel: hittade ingen dag som matchar", dag, "– fält i svaret:", list(svar)[:10])
    return None


# ---------- Matsedel från PDF som mejlats till Gmail-kontot ----------
VARDAGAR = ["måndag", "tisdag", "onsdag", "torsdag", "fredag"]
MAN_KORT = {"jan": 1, "feb": 2, "mar": 3, "apr": 4, "maj": 5, "jun": 6, "jul": 7, "aug": 8,
            "sep": 9, "okt": 10, "nov": 11, "dec": 12}
SKRAP = re.compile(r"(skolmaten|sida \d|page \d|www\.|https?://|^vecka|^v\.? ?\d|^\d+ ?/ ?\d+$|^[\d\s.,/-]+$)", re.I)


def _ar_for(manad_eller_vecka, dag, vecka=False):
    """Gissa år när PDF:en inte anger det (hanterar årsskiftet)."""
    ref = dag.isocalendar()[1] if vecka else dag.month
    spann = 26 if vecka else 6
    if manad_eller_vecka < ref - spann:
        return dag.year + 1
    if manad_eller_vecka > ref + spann:
        return dag.year - 1
    return dag.year


def tolka_meny_text(text, dag):
    """Returnerar {datum: 'rätt / rätt'} ur texten i en utskriven skolmaten-meny."""
    meny, vecka, aktuell, ratter = {}, None, None, []

    def spara():
        ratter[:] = [r for r in ratter if not re.fullmatch(r"menyn saknas\.?", r, re.I)]
        if aktuell and ratter:
            meny[aktuell] = " ".join(dict.fromkeys(ratter))[:200]

    for rad in (r.strip() for r in text.replace("\r", "").split("\n")):
        if not rad:
            continue
        mv = re.search(r"\b(?:vecka|v\.?)\s*(\d{1,2})\b", rad, re.I)
        md = re.match(r"^(måndag|tisdag|onsdag|torsdag|fredag|mån|tis|ons|tor|fre)\b[\s.,:-]*(.*)$", rad, re.I)
        if md:
            spara()
            ratter = []
            wd = next(i for i, n in enumerate(VARDAGAR) if n.startswith(md.group(1).lower()[:3]))
            rest = md.group(2)
            aktuell = None
            iso = re.search(r"(\d{4})-(\d{2})-(\d{2})", rest)
            dm = re.search(r"(\d{1,2})\s*(?:/\s*(\d{1,2})|\s+([a-zåäö]{3})[a-zåäö]*\.?)", rest, re.I)
            try:
                if iso:
                    aktuell = dt.date(int(iso.group(1)), int(iso.group(2)), int(iso.group(3)))
                    rest = rest.replace(iso.group(0), "")
                elif dm and (dm.group(2) or (dm.group(3) or "").lower()[:3] in MAN_KORT):
                    manad = int(dm.group(2)) if dm.group(2) else MAN_KORT[dm.group(3).lower()[:3]]
                    aktuell = dt.date(_ar_for(manad, dag), manad, int(dm.group(1)))
                    rest = rest.replace(dm.group(0), "")
                elif vecka:
                    aktuell = dt.date.fromisocalendar(_ar_for(vecka, dag, vecka=True), vecka, wd + 1)
            except ValueError:
                aktuell = None
            rest = rest.strip(" -–:,.")
            if rest and not SKRAP.search(rest):
                ratter.append(rest)
            continue
        if mv and len(rad) < 40:
            spara()
            vecka, aktuell, ratter = int(mv.group(1)), None, []
            continue
        if aktuell and not SKRAP.search(rad) and len(ratter) < 3:
            ratter.append(rad)
    spara()
    return meny


def pdf_text(data):
    """Läser PDF:en kolumn för kolumn (skolmatens utskrift har två veckor bredvid varandra)."""
    import io
    import logging
    import pdfplumber  # installeras i workflow-filen
    logging.getLogger("pdfminer").setLevel(logging.ERROR)
    delar = []
    with pdfplumber.open(io.BytesIO(data)) as pdf:
        for sida in pdf.pages:
            mitt = sida.width / 2
            for box in ((0, 0, mitt, sida.height), (mitt, 0, sida.width, sida.height)):
                delar.append(sida.crop(box).extract_text() or "")
    return "\n".join(delar)


def ai_meny(text, dag, nyckel, modell):
    fraga = (f"Här är texten ur en matsedel för en förskola. Vilken lunch serveras {VECKODAGAR[dag.weekday()]} {dag.isoformat()}? "
             "Svara ENDAST med rätten/rätterna på en rad, eller med ordet SAKNAS om dagen inte finns i menyn.\n\n" + text[:12000])
    kropp = json.dumps({"model": modell, "max_tokens": 200, "messages": [{"role": "user", "content": fraga}]}).encode()
    req = urllib.request.Request("https://api.anthropic.com/v1/messages", data=kropp, method="POST", headers={
        "x-api-key": nyckel, "anthropic-version": "2023-06-01", "content-type": "application/json"})
    with urllib.request.urlopen(req, timeout=60) as r:
        svar = json.loads(r.read().decode())
    t = "".join(b.get("text", "") for b in svar.get("content", [])).strip()
    return None if not t or "SAKNAS" in t.upper() else t[:200]


def hamta_matsedel_pdf(adress, losen, dag, ai_nyckel=None, modell=None):
    m = imaplib.IMAP4_SSL("imap.gmail.com")
    m.login(adress, losen)
    mapp = _allmail_mapp(m)
    if m.select(mapp, readonly=True)[0] != "OK":
        m.select("INBOX", readonly=True)
    q = '"(subject:skolmat OR subject:skolmaten OR subject:meny OR subject:matsedel) filename:pdf newer_than:60d"'
    typ, data = m.search(None, "X-GM-RAW", q)
    ids = data[0].split() if typ == "OK" and data and data[0] else []
    logg(f"Matsedel: {len(ids)} mejl med meny-PDF senaste 60 dagarna")
    alla, nyaste_text = {}, None
    for i in reversed(ids[-5:]):  # nyaste först
        typ, d = m.fetch(i, "(RFC822)")
        if typ != "OK":
            continue
        msg = email.message_from_bytes(d[0][1], policy=email.policy.default)
        for del_ in msg.iter_attachments():
            namn = (del_.get_filename() or "").lower()
            if del_.get_content_type() != "application/pdf" and not namn.endswith(".pdf"):
                continue
            text = pdf_text(del_.get_payload(decode=True))
            nyaste_text = nyaste_text or text
            meny = tolka_meny_text(text, dag)
            veckor = sorted({x.isocalendar()[1] for x in meny})
            logg(f"Matsedel: PDF med {len(text)} tecken, {len(meny)} dagar tolkade (vecka {veckor or '–'})")
            for k, v in meny.items():
                alla.setdefault(k, v)  # nyaste PDF:en vinner om samma dag finns i flera
    m.logout()
    if alla:
        logg(f"Matsedel: menyn räcker t.o.m. {max(alla)}")
    if dag in alla:
        return alla[dag], alla
    if ai_nyckel and nyaste_text:
        svar = ai_meny(nyaste_text, dag, ai_nyckel, modell)
        if svar:
            logg("Matsedel: dagen hittades med AI")
            return svar, alla
    logg(f"Matsedel: {dag} finns inte i någon PDF – dags att mejla en ny meny?")
    return None, alla


# ---------- Kryptering (läses av docs/index.html med Web Crypto) ----------
def kryptera(obj, losen):
    salt, iv = secrets.token_bytes(16), secrets.token_bytes(12)
    nyckel = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=PBKDF2_ITER).derive(losen.encode())
    ct = AESGCM(nyckel).encrypt(iv, json.dumps(obj, ensure_ascii=False).encode(), None)
    b = lambda x: base64.b64encode(x).decode()  # noqa: E731
    return {"v": 1, "iter": PBKDF2_ITER, "salt": b(salt), "iv": b(iv), "data": b(ct)}


# ---------- Middagsförslag: en plan per vecka, sparas mellan körningarna ----------
MIDDAG_PROMPT = """Du planerar vardagsmiddagar för en barnfamilj i Göteborg på västkusten. Det är {manad} {ar}.
Barnen äter lunch på förskolan enligt menyn nedan. Föreslå EN middag per dag, måndag–fredag ({vecka}).

Regler:
1. Variation mot lunchen samma dag: inte samma huvudprotein eller typ av rätt (fisk till lunch → inte fisk till middag,
   pasta till lunch → inte pasta). Sträva efter balans över veckan sett till både lunch och middag
   (fisk/skaldjur, kyckling, kött, vegetariskt). Saknas lunch för en dag väljer du fritt.
2. Säsong: välj själv grönsaker, rotfrukter, frukt och fisk/skaldjur som är i säsong i Sverige och på västkusten
   just i {manad}. Varje middag ska innehålla minst en säsongsvara. Lista de säsongsvaror du utgått från.
3. Måndag–torsdag: vardagsmat, ca 30–40 minuter, barnvänliga smaker.
4. Fredag: något lite mer påkostat och festligt att se fram emot (t.ex. färska räkor, fisk i ugn med goda tillbehör).
5. Inga recept. "forslag" max 60 tecken. "varfor" max 80 tecken, t.ex. "Säsongens grönkål – ingen fisk, lunchen var lax".
{onskemal}
Lunchmeny:
{luncher}

Svara ENDAST med JSON:
{{"sasong":{{"gronsaker":["..."],"fisk":["..."]}},"dagar":[{{"datum":"YYYY-MM-DD","forslag":"...","varfor":"..."}}]}}"""


def veckonyckel(d):
    y, w, _ = d.isocalendar()
    return f"{y}-V{w:02d}"


def middagsplan(tidigare, dag, meny, nyckel, modell, reservmodell, onskemal=""):
    """Behåller veckans plan om den finns, annars tas en ny fram (ett AI-anrop per vecka)."""
    nyckel_v = veckonyckel(dag)
    if tidigare and tidigare.get("vecka") == nyckel_v and not os.environ.get("NY_MIDDAGSPLAN"):
        logg(f"Middag: behåller planen för {nyckel_v}")
        return tidigare
    if os.environ.get("NY_MIDDAGSPLAN"):
        logg("Middag: ny plan begärd via Run workflow")
    if not nyckel:
        logg("Middag: ingen ANTHROPIC_API_KEY – inga middagsförslag")
        return tidigare if tidigare and tidigare.get("vecka") == nyckel_v else None
    mandag = dag - dt.timedelta(days=dag.weekday())
    dagar = [mandag + dt.timedelta(days=i) for i in range(5)]
    luncher = "\n".join(f"{KORT_DAG[d.weekday()]} {d.isoformat()}: {meny.get(d) or 'okänd'}" for d in dagar)
    prompt = MIDDAG_PROMPT.format(manad=MANADER[dag.month - 1], ar=dag.year,
                                  vecka=f"{dagar[0].day}/{dagar[0].month}–{dagar[-1].day}/{dagar[-1].month}",
                                  luncher=luncher, onskemal=(f"6. Familjens önskemål: {onskemal}" if onskemal else ""))
    svar = None
    for m in dict.fromkeys([modell, reservmodell]):
        try:
            svar = json_ur(ai_anrop(prompt, nyckel, m, max_tokens=2000))
            logg(f"Middag: ny plan för {nyckel_v} (modell {m})")
            break
        except Exception as e:  # noqa: BLE001
            logg(f"Middag: modell {m} misslyckades: {e}")
    if not svar:
        return tidigare if tidigare and tidigare.get("vecka") == nyckel_v else None
    per_datum = {x.get("datum"): x for x in svar.get("dagar", [])}
    plan = []
    for i, d in enumerate(dagar):
        x = per_datum.get(d.isoformat()) or (svar.get("dagar", [])[i] if i < len(svar.get("dagar", [])) else {})
        plan.append({"datum": d.isoformat(), "forslag": str(x.get("forslag") or "")[:80],
                     "varfor": str(x.get("varfor") or "")[:110], "lunch": meny.get(d)})
    s_ = svar.get("sasong") or {}
    return {"vecka": nyckel_v, "dagar": plan,
            "sasong": {"gronsaker": [str(v) for v in s_.get("gronsaker", [])][:8], "fisk": [str(v) for v in s_.get("fisk", [])][:6]}}


# ---------- Tillstånd: förra körningens data läses ur docs/data.json ----------
def dekryptera(blob, losen):
    salt, iv, ct = (base64.b64decode(blob[k]) for k in ("salt", "iv", "data"))
    nyckel = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=blob["iter"]).derive(losen.encode())
    return json.loads(AESGCM(nyckel).decrypt(iv, ct, None).decode())


def las_tillstand(losen):
    fil = ROT / "docs" / "data.json"
    try:
        return dekryptera(json.loads(fil.read_text(encoding="utf-8")), losen).get("_tillstand") or {}
    except FileNotFoundError:
        return {}
    except Exception as e:  # noqa: BLE001
        logg(f"Tillstånd: kunde inte läsa förra körningens data ({type(e).__name__}) – börjar om")
        return {}


def namnsdagar(dag, bevakade_text):
    """Dagens namn och nästa namnsdag bland de bevakade namnen."""
    lista = json.loads((ROT / "namnsdagar.json").read_text(encoding="utf-8"))["namn"]
    idag = lista.get(dag.strftime("%m-%d"), [])
    bevakade = [n.strip() for n in re.split(r"[,;\n]", bevakade_text or "") if n.strip()]
    kommande = []
    for namn in bevakade:
        for steg in range(0, 367):
            d = dag + dt.timedelta(days=steg)
            traff = [x for x in lista.get(d.strftime("%m-%d"), []) if x.lower() == namn.lower()]
            if traff:
                kommande.append({"namn": traff[0], "datum": d.isoformat()})
                break
        else:
            logg(f"Namnsdag: hittade inget datum för namn nr {bevakade.index(namn) + 1} – stavning?")
    kommande.sort(key=lambda x: x["datum"])
    return idag, kommande


def las_barn(s):
    barn = []
    for del_ in (s or "").split(";"):
        if "=" in del_:
            namn, grupp = del_.split("=", 1)
            barn.append({"namn": namn.strip(), "grupp": grupp.strip()})
    return barn


def main():
    # Hemligheter som klistrats in med radbrytning eller mellanslag i slutet ställer annars till det.
    for k in ("GMAIL_ADRESS", "GMAIL_APPLOSENORD", "ANTHROPIC_API_KEY", "SKOLMATEN_TOKEN", "SKOLMATEN_SKOLA", "BARN",
              "NAMNSDAGAR", "SIDANS_LOSENORD"):
        if os.environ.get(k):
            os.environ[k] = os.environ[k].strip()
    losen = os.environ.get("SIDANS_LOSENORD")
    if not losen:
        sys.exit("SIDANS_LOSENORD saknas – lägg till den som hemlighet i GitHub.")
    inst = json.loads((ROT / "installningar.json").read_text(encoding="utf-8"))
    ai_nyckel = os.environ.get("ANTHROPIC_API_KEY")
    modell = inst.get("ai_modell", "claude-haiku-4-5")
    barn = las_barn(os.environ.get("BARN"))
    if not barn:
        logg("OBS: hemligheten BARN saknas eller har fel format. Exempel: Ella=Tryggheten Rosa;Nils=Viljan Gul")
    gmail = (os.environ.get("GMAIL_ADRESS"), (os.environ.get("GMAIL_APPLOSENORD") or "").replace(" ", ""))
    nu = dt.datetime.now(TZ)
    dag, etikett = maldag(nu)
    fel = []
    tillstand = las_tillstand(losen)

    timmar = None
    try:
        timmar = hamta_vader(inst["plats"]["lat"], inst["plats"]["lon"], dag)
    except Exception as e:  # noqa: BLE001
        fel.append("vader"); logg("Väder:", e)

    unikum, punkter, kommande = [], [], []
    akt_tillstand = tillstand.get("aktiviteter") or {}
    if all(gmail):
        try:
            poster = hamta_unikum(gmail[0], gmail[1], barn)
            logg(f"Unikum: {len(poster)} inlägg för barnens grupper")
            if not ai_nyckel:
                logg("AI: ingen ANTHROPIC_API_KEY – använder enkel tolkning")
            punkter, kommande, unikum, akt_tillstand = uppdatera_aktiviteter(poster, akt_tillstand, dag, ai_nyckel, modell)
        except Exception as e:  # noqa: BLE001
            fel.append("unikum"); logg("Unikum/Gmail:", e)

    matsedel, meny = None, {}
    if os.environ.get("SKOLMATEN_TOKEN") and os.environ.get("SKOLMATEN_SKOLA"):
        try:
            matsedel = hamta_matsedel(os.environ["SKOLMATEN_TOKEN"], os.environ["SKOLMATEN_SKOLA"], dag)
        except Exception as e:  # noqa: BLE001
            fel.append("matsedel"); logg("Matsedel:", e)
    if all(gmail):
        try:
            pdf_dag, meny = hamta_matsedel_pdf(gmail[0], gmail[1], dag, ai_nyckel, modell)
            matsedel = matsedel or pdf_dag
        except ImportError:
            fel.append("matsedel"); logg("Matsedel: pdfplumber saknas – lägg till den på pip install-raden i workflow-filen")
        except Exception as e:  # noqa: BLE001
            fel.append("matsedel"); logg("Matsedel (PDF):", e)

    middag = tillstand.get("middag")
    try:
        middag = middagsplan(middag, dag, meny, ai_nyckel, inst.get("ai_modell_middag", "claude-sonnet-4-5"), modell,
                             inst.get("middag_onskemal", ""))
    except Exception as e:  # noqa: BLE001
        fel.append("middag"); logg("Middag:", e)

    namn_idag, namn_kommande = [], []
    try:
        namn_idag, namn_kommande = namnsdagar(dag, os.environ.get("NAMNSDAGAR"))
    except Exception as e:  # noqa: BLE001
        logg("Namnsdagar:", e)

    innehall = {
        "dag": dagtext(dag, etikett), "datum": dag.isoformat(),
        "relativ": etikett.lower() if etikett else "på " + VECKODAGAR[dag.weekday()], "hamtad": nu.strftime("%-d/%-m %H:%M"),
        "barn": [b["namn"] for b in barn], "lamning": inst["lamning"], "hamtning": inst["hamtning"],
        "timmar": timmar, "namnsdag": namn_idag, "bevakade_namnsdagar": namn_kommande,
        "unikum": unikum, "unikum_punkter": punkter, "aktiviteter": kommande,
        "matsedel": matsedel, "meny_slut": max(meny).isoformat() if meny else None, "middag": middag, "fel": fel,
        "_tillstand": {"aktiviteter": akt_tillstand, "middag": middag},
    }
    (ROT / "docs" / "data.json").write_text(json.dumps(kryptera(innehall, losen)), encoding="utf-8")
    logg(f"Klart: {innehall['dag']}, {len(timmar or [])} väder-timmar, {len(punkter)} punkter i gula rutan, "
         f"matsedel {'ja' if matsedel else 'nej'}, middag {'ja' if middag else 'nej'}, fel: {fel or 'inga'}")


if __name__ == "__main__":
    main()
