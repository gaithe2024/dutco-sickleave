/**
 * QR code on the certificate -> the authority's own original copy.
 * The phone/browser reads the QR code and sends us the link. If the link is on an
 * official UAE government site we download the original document the authority
 * serves there and compare it with the uploaded copy (name, Emirates ID, dates).
 * We never get around logins or human checks: if the site does not hand the
 * original to us, we say so and HR opens the link themselves.
 */
const UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Safari/537.36 DUTCO-SickLeave";
const OFFICIAL_QR_RE = /(^|\.)(gov\.ae|abudhabi\.ae|tamm\.abudhabi|malaffi\.ae|seha\.ae)$/i;
const MAX_PDF = 8 * 1024 * 1024;

function qrLink(raw) {
  const t = String(raw || "").trim().slice(0, 600);
  if (!/^https?:\/\//i.test(t)) return null;
  try {
    const u = new URL(t);
    const host = u.hostname.toLowerCase().replace(/^www\./, "");
    return { url: u.href, host, official: OFFICIAL_QR_RE.test(host) };
  } catch { return null; }
}

async function fetchJar(url, opts, jar, ms) {
  let u = url; let o = { ...opts };
  for (let i = 0; i < 8; i++) {
    const headers = { "user-agent": UA, "accept-language": "en", ...(o.headers || {}) };
    const ck = [...jar].map(([k, v]) => `${k}=${v}`).join("; ");
    if (ck) headers.cookie = ck;
    const res = await fetch(u, { ...o, headers, redirect: "manual", signal: AbortSignal.timeout(ms) });
    for (const sc of (typeof res.headers.getSetCookie === "function" ? res.headers.getSetCookie() : [])) {
      const kv = sc.split(";")[0]; const j = kv.indexOf("=");
      if (j > 0) jar.set(kv.slice(0, j).trim(), kv.slice(j + 1).trim());
    }
    const loc = res.headers.get("location");
    if (res.status >= 300 && res.status < 400 && loc) { u = new URL(loc, u).href; o = { method: "GET" }; continue; }
    return { res, url: u };
  }
  throw new Error("too many redirects");
}
const isPdf = (b) => b && b.length > 100 && b.slice(0, 5).toString("latin1") === "%PDF-";
const amp = (s) => String(s || "").replace(/&amp;/g, "&");

// DHA (Sheryan "QR-reader"): the page asks its own server for the document, which comes back as base64 PDF.
async function dhaOriginal(link, jar) {
  const page = await fetchJar(link.url, { method: "GET" }, jar, 20000);
  if (!page.res.ok) return { status: "unavailable", note: `page ${page.res.status}` };
  const html = await page.res.text();
  const base = (html.match(/<base[^>]*href="([^"]+)"/i) || [])[1];
  const dl = (html.match(/var\s+downloadQRCodeURL\s*=\s*'([^']+)'/) || [])[1];
  const p3 = (html.match(/var\s+p3\s*=\s*'([^']*)'/) || [])[1];
  const p8 = (html.match(/var\s+p8\s*=\s*'([^']*)'/) || [])[1];
  if (!dl || !p8) return { status: "unavailable", note: "download address not found" };
  const target = new URL(dl, base ? new URL(amp(base), page.url) : page.url).href
    + `?placeHolder3=${encodeURIComponent(p3 || "")}&placeHolder8=${encodeURIComponent(p8)}`;
  const r = await fetchJar(target, {
    method: "POST",
    headers: { "x-requested-with": "XMLHttpRequest", "content-type": "application/x-www-form-urlencoded; charset=UTF-8", referer: page.url, origin: "https://services.dha.gov.ae" },
  }, jar, 25000);
  const txt = await r.res.text();
  let b64 = "";
  try { const j = JSON.parse(txt); b64 = j.base64Img || j.base64 || j.data || ""; } catch { /* not JSON */ }
  if (!b64) return { status: /not\s*found|invalid|no\s*record/i.test(txt) ? "not_found" : "unavailable", note: "no document in reply" };
  const pdf = Buffer.from(b64, "base64");
  if (!isPdf(pdf)) return { status: "unavailable", note: "reply is not a PDF" };
  return { status: "ok", pdf };
}

// Any other official link: accept it only if it hands back a PDF directly.
async function directOriginal(link, jar) {
  const r = await fetchJar(link.url, { method: "GET" }, jar, 12000);
  if (!r.res.ok) return { status: "unavailable", note: `page ${r.res.status}` };
  const ab = await r.res.arrayBuffer();
  if (ab.byteLength > MAX_PDF) return { status: "unavailable", note: "too large" };
  const buf = Buffer.from(ab);
  if (isPdf(buf)) return { status: "ok", pdf: buf };
  return { status: "unavailable", note: `not a PDF (${r.res.headers.get("content-type") || "?"})` };
}

async function pdfText(buf) {
  const parse = require("pdf-parse/lib/pdf-parse.js");
  const d = await parse(buf, { max: 3 });
  return String(d.text || "").replace(/\s+/g, " ").trim();
}

// ---------- comparing the authority's original with the uploaded copy ----------
const letters = (s) => String(s || "").toLowerCase().normalize("NFKD").replace(/[^a-z]/g, "");
const nameTokens = (s) => String(s || "").toLowerCase().normalize("NFKD").replace(/[^a-z\s]/g, " ").split(/\s+/).filter((w) => w.length >= 3);
function dateForms(iso) {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(String(iso || ""));
  if (!m) return [];
  const [, y, mo, d] = m;
  return [`${d}-${mo}-${y}`, `${d}/${mo}/${y}`, `${y}-${mo}-${d}`, `${d}.${mo}.${y}`, `${Number(d)}/${Number(mo)}/${y}`, `${Number(d)}-${Number(mo)}-${y}`];
}
function compare(text, cert) {
  const T = String(text || "");
  const joinedDigits = T.replace(/(\d)[\s-](?=\d)/g, "$1");
  const id = String(cert.patientId || "").replace(/\D/g, "");
  const idKnown = id.length >= 10;
  const idOk = idKnown ? joinedDigits.includes(id) : null;
  const toks = nameTokens(cert.patientName);
  const L = letters(T);
  const nameHits = toks.filter((w) => L.includes(w)).length;
  const nameScore = toks.length ? nameHits / toks.length : null;
  const startOk = cert.start ? dateForms(cert.start).some((f) => T.includes(f)) : null;
  const endOk = cert.end ? dateForms(cert.end).some((f) => T.includes(f)) : null;
  const ref = String(cert.reference || "").toUpperCase().replace(/[^A-Z0-9]/g, "");
  const refOk = ref.length >= 6 ? T.toUpperCase().replace(/[^A-Z0-9]/g, "").includes(ref) : null;
  const who = idOk === true || (nameScore !== null && nameScore >= 0.6);
  const match = T.length > 80 && who && startOk !== false && endOk !== false && (startOk || endOk);
  const differs = [];
  if (T.length > 80) {
    if (idOk === false) differs.push("Emirates ID");
    if (nameScore !== null && nameScore < 0.4 && idOk !== true) differs.push("patient name");
    if (startOk === false || endOk === false) differs.push("leave dates");
  }
  return { match: !!match && !differs.length, differs, idOk, nameScore, startOk, endOk, refOk, textLength: T.length };
}

/** Download the original behind an official QR link and compare it. Never throws. */
async function checkQrOriginal(link, cert) {
  if (!link || !link.official) return { status: "skipped" };
  const jar = new Map();
  try {
    const got = /(^|\.)dha\.gov\.ae$/i.test(link.host) && /QR-reader/i.test(link.url)
      ? await dhaOriginal(link, jar)
      : await directOriginal(link, jar);
    if (got.status !== "ok") return { status: got.status, note: got.note || "" };
    const text = await pdfText(got.pdf);
    if (text.length < 40) return { status: "unreadable", note: "original has no readable text" };
    const c = compare(text, cert);
    return { status: c.match ? "match" : c.differs.length ? "mismatch" : "unclear", ...c };
  } catch (e) {
    return { status: "unavailable", note: String(e && e.message || e).slice(0, 160) };
  }
}

module.exports = { qrLink, checkQrOriginal, compare };
