// Jetty Ambassador Store: static site + order relay into ApparelMagic.
// No dependencies; needs Node 18+.
//
// Railway Variables:
//   AM_TOKEN           ApparelMagic API token (Settings > API > Tokens). Required to send orders.
//   AM_SUBDOMAIN       defaults to "jetty"  ->  https://jetty.app.apparelmagic.com/api/json/
//   AM_WAREHOUSE_NAME  defaults to "Distribution Center"
//   AM_WAREHOUSE_ID    optional; skips the warehouse lookup
//   AM_DRY_RUN         "1" = do every lookup but do NOT create the order; returns what would be sent
//   ADMIN_KEY          optional; required as ?key= for /api/health?check=1

const http = require("http");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const ROOT = __dirname;
const PORT = process.env.PORT || 3000;
const AM_TOKEN = process.env.AM_TOKEN || "";
const AM_BASE = process.env.AM_BASE_URL || `https://${process.env.AM_SUBDOMAIN || "jetty"}.app.apparelmagic.com/api/json/`;
const WAREHOUSE_NAME = process.env.AM_WAREHOUSE_NAME || "Distribution Center";
const DRY_RUN = process.env.AM_DRY_RUN === "1";
const DIVISION_NAME = process.env.AM_DIVISION_NAME || "MARKETING / PROMO";
const SOURCE_FIELD = process.env.AM_SOURCE_FIELD || "source";   // order header field that holds Source
const SOURCE_VALUE = process.env.AM_SOURCE_VALUE || "B2B";
const DEFAULT_STATE = "NJ";
const BUILD = "2026-10-06 volume check";
// Site password (Railway variable SITE_PASSWORD). Unset = no password. Changing it signs everyone out.
const SITE_PASSWORD = process.env.SITE_PASSWORD || "";
const AUTH_KEY = crypto.createHash("sha256").update("jas-auth:" + SITE_PASSWORD).digest();
const AUTH_DAYS = 90;
function authCookie() {
  const exp = String(Date.now() + AUTH_DAYS * 864e5);
  return exp + "." + crypto.createHmac("sha256", AUTH_KEY).update(exp).digest("hex");
}
function isAuthed(req) {
  if (!SITE_PASSWORD) return true;
  const m = String(req.headers.cookie || "").match(/(?:^|;\s*)jas_auth=([0-9]+)\.([0-9a-f]{64})/);
  if (!m || Number(m[1]) < Date.now()) return false;
  const want = crypto.createHmac("sha256", AUTH_KEY).update(m[1]).digest();
  const got = Buffer.from(m[2], "hex");
  return got.length === want.length && crypto.timingSafeEqual(got, want);
}
const tries = new Map(); // ip -> [timestamps]
function tooMany(ip) {
  const now = Date.now(), t = (tries.get(ip) || []).filter(x => now - x < 60000);
  t.push(now); tries.set(ip, t);
  return t.length > 10;
}
const STATES = {AL:"ALABAMA",AK:"ALASKA",AZ:"ARIZONA",AR:"ARKANSAS",CA:"CALIFORNIA",CO:"COLORADO",CT:"CONNECTICUT",DE:"DELAWARE",DC:"DISTRICT OF COLUMBIA",FL:"FLORIDA",GA:"GEORGIA",HI:"HAWAII",ID:"IDAHO",IL:"ILLINOIS",IN:"INDIANA",IA:"IOWA",KS:"KANSAS",KY:"KENTUCKY",LA:"LOUISIANA",ME:"MAINE",MD:"MARYLAND",MA:"MASSACHUSETTS",MI:"MICHIGAN",MN:"MINNESOTA",MS:"MISSISSIPPI",MO:"MISSOURI",MT:"MONTANA",NE:"NEBRASKA",NV:"NEVADA",NH:"NEW HAMPSHIRE",NJ:"NEW JERSEY",NM:"NEW MEXICO",NY:"NEW YORK",NC:"NORTH CAROLINA",ND:"NORTH DAKOTA",OH:"OHIO",OK:"OKLAHOMA",OR:"OREGON",PA:"PENNSYLVANIA",RI:"RHODE ISLAND",SC:"SOUTH CAROLINA",SD:"SOUTH DAKOTA",TN:"TENNESSEE",TX:"TEXAS",UT:"UTAH",VT:"VERMONT",VA:"VIRGINIA",WA:"WASHINGTON",WV:"WEST VIRGINIA",WI:"WISCONSIN",WY:"WYOMING",PR:"PUERTO RICO"};
function stateCode(v) {
  const t = String(v || "").trim().toUpperCase().replace(/\./g, "");
  if (STATES[t]) return t;
  const hit = Object.entries(STATES).find(([, n]) => n === t);
  return hit ? hit[0] : DEFAULT_STATE;
}
const UA = "JettyAmbassadorStore/1.0 (+https://jettyambassador.up.railway.app)";

// Per-season order settings. Update season.json each new season.
const SEASON = JSON.parse(fs.readFileSync(path.join(ROOT, "season.json"), "utf8")); // {season, startDate: "MM/DD/YYYY"}
const CATALOG = JSON.parse(fs.readFileSync(path.join(ROOT, "catalog.json"), "utf8")); // upc -> {s,size,p,d,c,a}

const PICKUP = {
  "pickup-flag": { label: "Pickup - Jetty Flagship Store", addr: "176 E Bay Ave 1st Floor, Manahawkin, NJ 08050" },
};

/* ---------- ambassador file: same scheme as the page (PBKDF2 -> AES-256-GCM) ---------- */
function fileIdFor(code) {
  return crypto.createHash("sha256").update("jetty-amb:" + code).digest("hex").slice(0, 20);
}
function legacyUnlock(code) {   // the old per-person files in a/ (still used for Jetty Admin, test accounts and to carry over existing links)
  if (!/^[A-Z0-9]{8,32}$/.test(code)) throw new Error("bad_code");
  const blob = JSON.parse(fs.readFileSync(path.join(ROOT, "a", fileIdFor(code) + ".json"), "utf8"));
  const key = crypto.pbkdf2Sync(code, Buffer.from(blob.s, "base64"), blob.k, 32, "sha256");
  const raw = Buffer.from(blob.c, "base64");
  const d = crypto.createDecipheriv("aes-256-gcm", key, Buffer.from(blob.i, "base64"));
  d.setAuthTag(raw.subarray(raw.length - 16));
  return JSON.parse(Buffer.concat([d.update(raw.subarray(0, raw.length - 16)), d.final()]).toString("utf8"));
}

/* ---------- ApparelMagic API ---------- */
const auth = () => ({ time: String(Math.floor(Date.now() / 1000)), token: AM_TOKEN });
function qs(obj, prefix) {
  const out = [];
  for (const [k, v] of Object.entries(obj)) {
    const key = prefix ? `${prefix}[${k}]` : k;
    if (v !== null && typeof v === "object") out.push(qs(v, key));
    else out.push(encodeURIComponent(key) + "=" + encodeURIComponent(v));
  }
  return out.filter(Boolean).join("&");
}
async function amGet(endpoint, params = [], extra = {}) {
  const body = { ...auth(), ...extra };
  if (params.length) body.parameters = params;
  const r = await fetch(AM_BASE + endpoint + "?" + qs(body), { headers: { "User-Agent": UA, Accept: "application/json" } });
  const j = await r.json().catch(() => ({}));
  if (!r.ok || (j.meta && j.meta.errors && j.meta.errors.length)) throw new Error(`AM GET ${endpoint} failed (${r.status}): ${JSON.stringify(j.meta?.errors || j).slice(0, 300)}`);
  return j.response || [];
}
async function amPost(endpoint, payload) {
  const r = await fetch(AM_BASE + endpoint, {
    method: "POST",
    headers: { "User-Agent": UA, "Content-Type": "application/json", Accept: "application/json" },
    body: JSON.stringify({ ...auth(), ...payload }),
  });
  const j = await r.json().catch(() => ({}));
  if (!r.ok || (j.meta && j.meta.errors && j.meta.errors.length)) throw new Error(`AM POST ${endpoint} failed (${r.status}): ${JSON.stringify(j.meta?.errors || j).slice(0, 500)}`);
  return j.response || [];
}

async function amPut(endpoint, payload) {
  const r = await fetch(AM_BASE + endpoint, {
    method: "PUT",
    headers: { "User-Agent": UA, "Content-Type": "application/json", Accept: "application/json" },
    body: JSON.stringify({ ...auth(), ...payload }),
  });
  const j = await r.json().catch(() => ({}));
  if (!r.ok || (j.meta && j.meta.errors && j.meta.errors.length)) throw new Error(`AM PUT ${endpoint} failed (${r.status}): ${JSON.stringify(j.meta?.errors || j).slice(0, 300)}`);
  return j.response || [];
}

const cache = { divisionId: process.env.AM_DIVISION_ID || "", warehouseId: process.env.AM_WAREHOUSE_ID || "", customers: new Map(), skus: new Map() };
async function warehouseId() {
  if (cache.warehouseId) return cache.warehouseId;
  const rows = await amGet("warehouses/");
  const w = rows.find(r => String(r.name || r.warehouse_name || "").trim().toLowerCase() === WAREHOUSE_NAME.toLowerCase());
  if (!w) throw new Error(`Warehouse "${WAREHOUSE_NAME}" not found in AM`);
  return (cache.warehouseId = String(w.warehouse_id || w.id));
}
async function divisionId() {
  if (cache.divisionId) return cache.divisionId;
  const norm = x => String(x || "").replace(/\s+/g, " ").trim().toLowerCase();
  const rows = await amGet("divisions/");
  const d = rows.find(r => [r.name, r.division_name, r.description, r.code].some(v => norm(v) === norm(DIVISION_NAME)));
  if (!d) throw new Error(`Division "${DIVISION_NAME}" not found in AM`);
  return (cache.divisionId = String(d.division_id || d.id));
}
async function customerId(name) {
  if (cache.customers.has(name)) return cache.customers.get(name);
  const rows = await amGet("customers/", [{ field: "customer_name", operator: "=", value: name }]);
  const exact = rows.filter(r => String(r.customer_name || "").trim() === name.trim());
  if (exact.length !== 1) throw new Error(`AM customer "${name}": ${exact.length ? "more than one match" : "not found"}`);
  const id = String(exact[0].customer_id);
  cache.customers.set(name, id);
  return id;
}
async function skuIds(upcs) {
  const need = upcs.filter(u => !cache.skus.has(u));
  for (let i = 0; i < need.length; i += 50) {
    const chunk = need.slice(i, i + 50);
    const rows = await amGet("inventory/", chunk.map(u => ({ field: "upc_display", operator: "=", value: u, include_type: "OR" })));
    for (const r of rows) if (r.upc_display) cache.skus.set(String(r.upc_display), String(r.sku_id));
  }
  const missing = upcs.filter(u => !cache.skus.has(u));
  if (missing.length) throw new Error(`UPC not found in AM: ${missing.join(", ")}`);
  return Object.fromEntries(upcs.map(u => [u, cache.skus.get(u)]));
}

/* ---------- season-to-date spend (read back from AM, so edits/cancels in AM count) ---------- */
// An ambassador's season orders = their AM customer + their season PO (e.g. "Werner AMB, SUM27").
// A new season gets a new PO code, so the total starts at $0 automatically.
const recent = new Map();     // po -> [{amOrderId, retail, units, at}] created since this server started (covers AM lag)
const spentCache = new Map(); // customer|po -> {at, data}
// Two ambassadors can share a PO (e.g. "Woodin AMB, SUM27" for Bree and Kurtis), so everything is keyed by AM customer AND PO.
const ambKey = me => `${String(me.amc || "").trim().toLowerCase()}|${String(me.po || "").trim().toLowerCase()}`;
const poOwner = po => String(po || "").split(/\s+AMB\b/i)[0].trim().toLowerCase();
function orderRetail(o) {
  if (String(o.credit_status || "").toLowerCase() === "cancelled") return { retail: 0, units: 0 };
  const items = Array.isArray(o.order_items) ? o.order_items : [];
  if (!items.length) return { retail: Number(o.amount_subtotal || 0), units: Number(o.qty || 0) - Number(o.qty_cxl || 0) };
  let retail = 0, units = 0;
  for (const it of items) { const q = Number(it.qty || 0) - Number(it.qty_cxl || 0); units += q; retail += q * Number(it.unit_price || 0); }
  return { retail, units };
}
async function seasonSpend(me, fresh = false) {
  const hit = spentCache.get(ambKey(me));
  if (!fresh && hit && Date.now() - hit.at < 60000) return hit.data;
  const cid = await customerId(me.amc);
  const rows = await amGet("orders/", [
    { field: "customer_id", operator: "=", value: cid, include_type: "AND" },
    { field: "customer_po", operator: "=", value: me.po, include_type: "AND" },
  ], { pagination: { page_size: 1000 } });
  const orders = rows.filter(o => String(o.customer_id) === cid && String(o.customer_po || "").trim() === me.po)
    .map(o => ({ amOrderId: String(o.order_id), date: o.date || "", ...orderRetail(o) }))
    .filter(o => o.units > 0);
  // Just-placed orders count until AM lists them (AM can lag a minute). Once AM has it, or after 10 minutes, AM alone decides,
  // so an order deleted or cancelled in AM drops off the allowance bar.
  const keep = (recent.get(ambKey(me)) || []).filter(r => !orders.some(o => o.amOrderId === String(r.amOrderId)) && Date.now() - (r.at || 0) < 10 * 60000);
  recent.set(ambKey(me), keep);
  for (const r of keep) orders.push(r);
  const data = { spent: Math.round(orders.reduce((t, o) => t + o.retail, 0) * 100) / 100, orders };
  spentCache.set(ambKey(me), { at: Date.now(), data });
  return data;
}

/* ---------- profile: every season's ambassador orders for this customer ---------- */
const SEASON_NAMES = { SPR: "Spring", SUM: "Summer", FAL: "Fall", HOL: "Holiday" };
function seasonOfPo(po) {
  const m = String(po || "").match(/\bAMB,\s*([A-Z]{3})(\d{2})\b(.*)$/i);
  if (!m) return null;
  const code = m[1].toUpperCase() + m[2];
  return { code, label: `${SEASON_NAMES[m[1].toUpperCase()] || m[1].toUpperCase()} 20${m[2]}`, test: /TEST/i.test(m[3] || ""),
           sort: Number(m[2]) * 10 + ({ SPR: 1, SUM: 2, FAL: 3, HOL: 4 }[m[1].toUpperCase()] || 0) };
}
const histCache = new Map();
const HIDDEN_SEASONS = new Set((SEASON.hideSeasons || []).map(c => String(c).toUpperCase()));

/* ---------- product photos for past-season styles (not in this season's catalog) ---------- */
const CATALOG_IMG = (() => { try {
  const html = fs.readFileSync(path.join(ROOT, "index.html"), "utf8");
  const data = JSON.parse(html.match(/const PRODUCTS = (\[.*?\]);\n/s)[1]);
  return new Set(data.filter(p => p.imgs && /^https?:/.test(p.imgs[0] || "")).map(p => p.s));   // styles whose card already has an AM image
} catch (e) { return new Set(); } })();
const CATALOG_STYLES = (() => { try {
  const html = fs.readFileSync(path.join(ROOT, "index.html"), "utf8");
  return JSON.parse(html.match(/const PRODUCTS = (\[.*?\]);\n/s)[1]).map(p => p.s);
} catch (e) { return []; } })();
const imgCache = new Map(); // style -> {at, url}  (kept on the Volume too, so a restart doesn't re-ask AM for every style)
try { for (const [k, v] of Object.entries(JSON.parse(fs.readFileSync(path.join(process.env.DATA_DIR || (fs.existsSync("/data") ? "/data" : path.join(ROOT, "data")), "am-images.json"), "utf8")))) imgCache.set(k, v); } catch (e) {}
function saveImgCache() { try { const d = process.env.DATA_DIR || (fs.existsSync("/data") ? "/data" : path.join(ROOT, "data")); fs.mkdirSync(d, { recursive: true }); fs.writeFileSync(path.join(d, "am-images.json"), JSON.stringify(Object.fromEntries(imgCache))); } catch (e) {} }
function findImageUrl(obj) {
  if (!obj) return "";
  if (typeof obj === "string") return /^https?:\/\/\S+\.(jpe?g|png|webp)(\?\S*)?$/i.test(obj.trim()) ? obj.trim() : "";
  if (Array.isArray(obj)) { for (const v of obj) { const u = findImageUrl(v); if (u) return u; } return ""; }
  if (typeof obj === "object") {
    // prefer fields that look like the main picture
    for (const k of Object.keys(obj).sort((a, b) => (/pic|image|photo/i.test(b) ? 1 : 0) - (/pic|image|photo/i.test(a) ? 1 : 0))) {
      const u = findImageUrl(obj[k]); if (u) return u;
    }
  }
  return "";
}
const BOOTED = Date.now(); let catalogImgJob = null;   // one AM lookup at a time, shared by everyone loading the store
async function productImages(styles, { catalog = false } = {}) {
  // Store styles: re-checked hourly and after every deploy, so a photo swapped in AM shows up on the site quickly.
  // Past-season styles: a day is fine.
  const fresh = s => { const c = imgCache.get(s); if (!c) return false;
    return catalog ? c.at > BOOTED && Date.now() - c.at < 36e5 : Date.now() - c.at < 864e5; };
  const need = [...new Set(styles)].filter(s => s && !CATALOG_IMG.has(s) && !fresh(s));
  for (let i = 0; i < need.length; i += 40) {
    const chunk = need.slice(i, i + 40);
    let rows = [];
    try { rows = await amGet("products/", chunk.map(st => ({ field: "style_number", operator: "=", value: st, include_type: "OR" })), { pagination: { page_size: 1000 } }); }
    catch (e) { console.error(JSON.stringify({ event: "product_images_failed", error: e.message })); }
    for (const st of chunk) {
      const r = rows.find(x => String(x.style_number || "").trim() === st);
      imgCache.set(st, { at: Date.now(), url: r ? findImageUrl(r) : "" });
    }
  }
  if (need.length) saveImgCache();
  return Object.fromEntries([...new Set(styles)].map(s => [s, (imgCache.get(s) || {}).url || ""]));
}

/* ---------- staff: every ambassador's orders grouped by season ---------- */
async function customerIdsFor(names) {
  const need = [...new Set(names.filter(n => n && !cache.customers.has(n)))];
  for (let i = 0; i < need.length; i += 40) {
    const chunk = need.slice(i, i + 40);
    const rows = await amGet("customers/", chunk.map(n => ({ field: "customer_name", operator: "=", value: n, include_type: "OR" })), { pagination: { page_size: 1000 } });
    for (const n of chunk) {
      const hits = rows.filter(r => String(r.customer_name || "").trim() === n.trim());
      if (hits.length === 1) cache.customers.set(n, String(hits[0].customer_id));
    }
  }
  return Object.fromEntries(names.map(n => [n, cache.customers.get(n) || null]));
}
async function ordersForCustomers(ids) {
  const out = [];
  for (let i = 0; i < ids.length; i += 30) {
    const chunk = ids.slice(i, i + 30); let last = null;
    for (let page = 0; page < 20; page++) {
      const pag = { page_size: 1000 }; if (last) pag.last_id = String(last);
      const r = await fetch(AM_BASE + "orders/?" + qs({ ...auth(), parameters: chunk.map(id => ({ field: "customer_id", operator: "=", value: id, include_type: "OR" })), pagination: pag }),
        { headers: { "User-Agent": UA, Accept: "application/json" } });
      const j = await r.json().catch(() => ({}));
      if (!r.ok) throw new Error(`AM GET orders failed (${r.status})`);
      out.push(...(j.response || []));
      last = j.meta?.pagination?.last_id; if (!last) break;
    }
  }
  const want = new Set(ids), seenIds = new Set();
  return out.filter(o => want.has(String(o.customer_id)) && !seenIds.has(String(o.order_id)) && seenIds.add(String(o.order_id)));
}
let seasonsCache = null;
async function seasonOverview(roster, fresh) {
  if (!fresh && seasonsCache && Date.now() - seasonsCache.at < 120000) return seasonsCache.data;
  const ids = await customerIdsFor(roster.map(r => r.amc).filter(Boolean));
  const byCust = new Map(); for (const r of roster) if (ids[r.amc]) byCust.set(ids[r.amc], [...(byCust.get(ids[r.amc]) || []), r]);
  const orders = await ordersForCustomers([...byCust.keys()]);
  const cur = seasonOfPo(roster[0]?.po);
  const seasons = new Map();
  for (const o of orders) {
    const s = seasonOfPo(o.customer_po); if (!s || s.test) continue;
    const cands = byCust.get(String(o.customer_id)) || [];
    const last = String(o.customer_po).split(" AMB")[0].trim().toLowerCase();
    const amb = cands.length === 1 ? cands[0] : cands.find(c => c.po.toLowerCase().startsWith(last + " amb")) || cands[0];
    if (!amb) continue;
    const { retail, units } = orderRetail(o);
    if (units <= 0) continue;
    if (!seasons.has(s.code)) seasons.set(s.code, { code: s.code, label: s.label, sort: s.sort, people: new Map() });
    const ppl = seasons.get(s.code).people;
    if (!ppl.has(amb.id)) ppl.set(amb.id, { id: amb.id, n: amb.n, allowance: s.code === cur?.code ? amb.a : (amb.pa || {})[s.code] ?? null, orders: 0, units: 0, retail: 0, pending: 0, last: "", items: {} });
    const p = ppl.get(amb.id);
    if (String(o.credit_status || "").toLowerCase() !== "cancelled") for (const it of (o.order_items || [])) {
      const q = Number(it.qty || 0) - Number(it.qty_cxl || 0); if (q <= 0) continue;
      const st = String(it.style_number || ""), k = st + "|" + String(it.size || "");
      if (!p.items[k]) p.items[k] = { s: st, d: String(it.description || ""), c: String(it.attr_2 || ""), z: String(it.size || ""), q: 0 };
      p.items[k].q += q;
    }
    p.orders++; p.units += units; p.retail += retail;
    if (String(o.credit_status || "").toLowerCase() === "pending") p.pending++;
    if (String(o.date || "") > p.last) p.last = String(o.date || "");
  }
  if (cur && !seasons.has(cur.code)) seasons.set(cur.code, { code: cur.code, label: cur.label, sort: cur.sort, people: new Map() });
  const data = [...seasons.values()].sort((a, b) => b.sort - a.sort).map(s => {
    const people = [...s.people.values()].map(p => ({ ...p, items: Object.values(p.items), retail: Math.round(p.retail * 100) / 100 })).sort((a, b) => a.n.localeCompare(b.n));
    const orderedIds = new Set(people.map(p => p.id));
    return { code: s.code, label: s.label, current: s.code === cur?.code, people,
      notOrdered: roster.filter(r => !orderedIds.has(r.id)).map(r => ({ id: r.id, n: r.n, allowance: s.code === cur?.code ? r.a : (r.pa || {})[s.code] ?? null })),
      totals: { ambassadors: people.length, orders: people.reduce((t, p) => t + p.orders, 0), units: people.reduce((t, p) => t + p.units, 0),
                retail: Math.round(people.reduce((t, p) => t + p.retail, 0) * 100) / 100, pending: people.reduce((t, p) => t + p.pending, 0) } };
  });
  seasonsCache = { at: Date.now(), data };
  return data;
}

/* ---------- shipping / tracking ---------- */
// Finds tracking numbers on an order's shipments. Field names are matched loosely (anything containing "tracking")
// so it works whether AM stores them on the shipment or on its boxes/packages.
function carrierFor(num, hint) {
  const n = String(num).replace(/\s+/g, ""), h = String(hint || "").toLowerCase();
  if (/^1Z[0-9A-Z]{16}$/i.test(n) || h.includes("ups")) return { carrier: "UPS", url: `https://www.ups.com/track?tracknum=${encodeURIComponent(n)}` };
  if (h.includes("fedex") || /^\d{12}$|^\d{15}$/.test(n)) return { carrier: "FedEx", url: `https://www.fedex.com/fedextrack/?trknbr=${encodeURIComponent(n)}` };
  if (h.includes("usps") || /^(9[1-5]\d{18,24}|[A-Z]{2}\d{9}US)$/i.test(n)) return { carrier: "USPS", url: `https://tools.usps.com/go/TrackConfirmAction?tLabels=${encodeURIComponent(n)}` };
  if (h.includes("dhl")) return { carrier: "DHL", url: `https://www.dhl.com/us-en/home/tracking.html?tracking-id=${encodeURIComponent(n)}` };
  return { carrier: hint ? String(hint) : "", url: `https://www.google.com/search?q=${encodeURIComponent(n + " tracking")}` };
}
function findTracking(obj, hint, out = []) {
  if (Array.isArray(obj)) { obj.forEach(o => findTracking(o, hint, out)); return out; }
  if (!obj || typeof obj !== "object") return out;
  const localHint = obj.ship_via || obj.carrier || obj.shipping_method || obj.service || hint || "";
  for (const [k, v] of Object.entries(obj)) {
    if (v && typeof v === "object") findTracking(v, localHint, out);
    else if (/track/i.test(k) && !/url|link|status|date/i.test(k) && v && String(v).trim().length >= 8) {
      for (const num of String(v).split(/[\s,;]+/).filter(x => x.length >= 8)) out.push({ number: num, ...carrierFor(num, localHint) });
    }
  }
  return out;
}
const shipCache = new Map(); // order_id -> {at, data}
async function shipmentsFor(orderIds, fresh = false) {
  // Re-check every 2 minutes until a tracking number shows up, then every 5 minutes (so an edited number updates quickly).
  const need = orderIds.filter(id => { const c = shipCache.get(id); return fresh || !c || Date.now() - c.at > (c.data.tracking.length || c.data.invoiced ? 5 : 2) * 60000; });
  for (let i = 0; i < need.length; i += 25) {
    const chunk = need.slice(i, i + 25);
    let rows = [];
    try { rows = await amGet("shipments/", chunk.map(id => ({ field: "order_id", operator: "=", value: id, include_type: "OR" })), { pagination: { page_size: 1000 } }); }
    catch (e) { console.error(JSON.stringify({ event: "shipments_lookup_failed", error: e.message })); }
    // Invoices can carry the tracking number too (AM creates one when an order ships).
    try { rows = rows.concat((await amGet("invoices/", chunk.map(id => ({ field: "order_id", operator: "=", value: id, include_type: "OR" })), { pagination: { page_size: 1000 } })).map(r => ({ ...r, _invoice: true }))); }
    catch (e) { console.error(JSON.stringify({ event: "invoices_lookup_failed", error: e.message })); }
    const by = new Map(chunk.map(id => [id, []]));
    for (const r of rows) {
      const ids = new Set([r.order_id, ...(Array.isArray(r.shipment_items) ? r.shipment_items.map(x => x.order_id) : []), ...(Array.isArray(r.invoice_items) ? r.invoice_items.map(x => x.order_id) : [])].filter(Boolean).map(String));
      for (const id of ids) if (by.has(id)) by.get(id).push(r);
    }
    for (const [id, list] of by) {
      const seen = new Set(), tracking = findTracking(list).filter(t => !seen.has(t.number) && seen.add(t.number));
      const inv = list.find(r => r._invoice);
      shipCache.set(id, { at: Date.now(), data: { tracking, invoiced: !!inv, invoiceDate: inv ? (inv.date || "") : "", shipDate: (list.find(r => r.date || r.ship_date) || {}).date || (list[0] || {}).ship_date || "" } });
    }
  }
  return Object.fromEntries(orderIds.map(id => [id, (shipCache.get(id) || {}).data || { tracking: [] }]));
}
/* Live tracking (optional): Railway variable EASYPOST_API_KEY. Each tracking number becomes an EasyPost tracker
   (EasyPost dedupes the same number for 3 months), refreshed at most every 30 minutes. */
const EASYPOST = process.env.EASYPOST_API_KEY || "";
const liveCache = new Map(); // number -> {at, data}
const EP_CARRIER = { UPS: "UPS", FedEx: "FedEx", USPS: "USPS", DHL: "DHLExpress" };
async function liveTracking(t) {
  if (!EASYPOST || !t || !t.number) return null;
  const hit = liveCache.get(t.number);
  if (hit && Date.now() - hit.at < (hit.data && hit.data.status === "delivered" ? 864e5 : 30 * 60000)) return hit.data;
  try {
    const r = await fetch("https://api.easypost.com/v2/trackers", { method: "POST",
      headers: { Authorization: "Basic " + Buffer.from(EASYPOST + ":").toString("base64"), "Content-Type": "application/json" },
      body: JSON.stringify({ tracker: { tracking_code: t.number, ...(EP_CARRIER[t.carrier] ? { carrier: EP_CARRIER[t.carrier] } : {}) } }) });
    const j = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(`EasyPost ${r.status}: ${JSON.stringify(j.error || j).slice(0, 200)}`);
    const loc = l => l ? [l.city, l.state].filter(Boolean).map(x => String(x).replace(/\b\w+/g, w => w[0] + w.slice(1).toLowerCase())).join(", ") : "";
    const data = { status: j.status || "unknown", detail: j.status_detail || "", carrier: j.carrier || t.carrier || "", est: j.est_delivery_date || null,
      signedBy: j.signed_by || "", publicUrl: j.public_url || "", updated: j.updated_at || "",
      events: (j.tracking_details || []).slice().reverse().slice(0, 12).map(d => ({ at: d.datetime_local || d.datetime, msg: d.message || d.status, where: loc(d.tracking_location) })) };
    liveCache.set(t.number, { at: Date.now(), data });
    return data;
  } catch (e) { console.error(JSON.stringify({ event: "live_tracking_failed", number: t.number, error: e.message })); return hit ? hit.data : null; }
}

// Pickup orders: once AM marks them shipped they're "Ready for pickup"; the ambassador (or staff) confirms the pickup on the site.
const PICK_FILE = () => path.join(DATA_DIR, "pickups.json");
function readPickups() { try { return JSON.parse(fs.readFileSync(PICK_FILE(), "utf8")); } catch (e) { return {}; } }
function writePickups(m) { fs.mkdirSync(DATA_DIR, { recursive: true }); const t = PICK_FILE() + ".tmp"; fs.writeFileSync(t, JSON.stringify(m, null, 1)); fs.renameSync(t, PICK_FILE()); }
// Pickup/Delivery is written into the order notes (line 2: "Pickup - Jetty Distribution (…)" or "Delivery").
// Older orders carried it in shipping_info, which is now the order's Shipping Instructions.
function orderMethod(o) {
  const n = String(o.notes || "").match(/^(Pickup - [^(\n]+?|Delivery)\s*(\(|$)/m);
  if (n) return n[1].trim();
  const si = String(o.shipping_info || "").split("\n")[0].trim();
  return /^(pickup|delivery)\b/i.test(si) ? si : "";
}
function shipStatus(o, pickups) {
  const qty = Number(o.qty || 0) - Number(o.qty_cxl || 0), shipped = Number(o.qty_shipped || 0);
  const pickup = /^pickup/i.test(orderMethod(o));
  if (pickup) {
    const p = (pickups || {})[String(o.order_id)];
    if (p) return { state: "shipped", label: "Picked up", pickup, pickedUpAt: p.at, pickedUpBy: p.by };
    if (shipped <= 0) return { state: "processing", label: "Getting your order ready", pickup };
    return { state: "ready", label: shipped < qty ? "Partly ready for pickup" : "Ready for pickup", pickup, canConfirm: true };
  }
  if (shipped <= 0) return { state: "processing", label: "Not shipped yet", pickup };
  if (shipped < qty) return { state: "partial", label: "Partly shipped", pickup };
  return { state: "shipped", label: "Shipped", pickup };
}
async function allOrders(cid) {
  const out = []; let last = null;
  for (let page = 0; page < 20; page++) {
    const pag = { page_size: 1000 }; if (last) pag.last_id = String(last);
    const r = await fetch(AM_BASE + "orders/?" + qs({ ...auth(), parameters: [{ field: "customer_id", operator: "=", value: cid }], pagination: pag }),
      { headers: { "User-Agent": UA, Accept: "application/json" } });
    const j = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(`AM GET orders failed (${r.status})`);
    out.push(...(j.response || []));
    last = j.meta?.pagination?.last_id;
    if (!last) break;
  }
  return out.filter(o => String(o.customer_id) === cid);
}
async function history(me, fresh = false) {
  const hit = histCache.get(ambKey(me));
  if (!fresh && hit && Date.now() - hit.at < 60000) return hit.data;
  const cur = seasonOfPo(me.po);
  const rows = await allOrders(await customerId(me.amc));
  const seasons = new Map(), pickups = readPickups();
  for (const o of rows) {
    const s = seasonOfPo(o.customer_po); if (!s) continue;
    if (HIDDEN_SEASONS.has(s.code)) continue;               // seasons ambassadors didn't order (season.json "hideSeasons")
    if (s.test !== !!me.t) continue;                       // test link sees test orders only, ambassadors never see tests
    if (poOwner(o.customer_po) !== poOwner(me.po)) continue; // same customer AND this ambassador's PO name
    const cancelled = String(o.credit_status || "").toLowerCase() === "cancelled";
    const items = (o.order_items || []).map(it => {
      const qty = cancelled ? 0 : Number(it.qty || 0) - Number(it.qty_cxl || 0);
      return { style: it.style_number || "", desc: it.description || "", color: it.attr_2 || "", size: it.size || "", qty, retail: Number(it.unit_price || 0) };
    }).filter(it => it.qty > 0);
    if (!items.length) continue;
    if (!seasons.has(s.code)) seasons.set(s.code, { ...s, allowance: s.code === cur?.code ? Number(me.a) : (me.pa || {})[s.code] ?? null, orders: [] });
    const orderTrk = findTracking(Object.fromEntries(Object.entries(o).filter(([k]) => k !== "order_items")), o.ship_via || "");
    seasons.get(s.code).orders.push({ amOrderId: String(o.order_id), date: o.date || "", items, ship: shipStatus(o, pickups),
      method: orderMethod(o), shipVia: String(o.ship_via || ""), tracking: orderTrk,
      units: items.reduce((t, i) => t + i.qty, 0), retail: items.reduce((t, i) => t + i.qty * i.retail, 0) });
  }
  if (cur && !seasons.has(cur.code)) seasons.set(cur.code, { ...cur, allowance: Number(me.a), orders: [] });
  const pastStyles = [...seasons.values()].flatMap(s => s.orders.flatMap(o => o.items.map(i => i.style))).filter(st => !CATALOG_IMG.has(st));
  if (pastStyles.length) {
    const imgs = await productImages(pastStyles);
    for (const s of seasons.values()) for (const o of s.orders) for (const it of o.items) if (imgs[it.style]) it.img = imgs[it.style];
  }
  const allOrds = [...seasons.values()].flatMap(s => s.orders);
  // Delivery orders: look up shipments/invoices for tracking. Pickup orders not yet picked up: look for the invoice,
  // since Wholesale invoicing the order is the signal that it's ready for pickup.
  const shippedIds = allOrds.filter(o => o.ship.pickup ? !o.ship.pickedUpAt && o.ship.state !== "ready" : (o.ship.state !== "processing" || o.tracking.length)).map(o => o.amOrderId);
  if (shippedIds.length) {
    const info = await shipmentsFor(shippedIds, fresh);
    for (const o of allOrds) if (o.ship.pickup && info[o.amOrderId] && info[o.amOrderId].invoiced && !o.ship.pickedUpAt)
      o.ship = { state: "ready", label: "Ready for pickup", pickup: true, canConfirm: true, readySince: info[o.amOrderId].invoiceDate };
    for (const o of allOrds) if (!o.ship.pickup && info[o.amOrderId]) {
      const seen = new Set(o.tracking.map(t => t.number));
      o.tracking = o.tracking.concat(info[o.amOrderId].tracking.filter(t => !seen.has(t.number) && seen.add(t.number)));
      o.shipDate = info[o.amOrderId].shipDate;
    }
  }
  if (EASYPOST) await Promise.all(allOrds.flatMap(o => o.tracking.slice(0, 5).map(async t => { t.live = await liveTracking(t); })));
  const list = [...seasons.values()].map(s => ({ code: s.code, label: s.label, current: s.code === cur?.code, allowance: s.allowance,
    spent: Math.round(s.orders.reduce((t, o) => t + o.retail, 0) * 100) / 100, units: s.orders.reduce((t, o) => t + o.units, 0),
    orders: s.orders.sort((a, b) => Number(b.amOrderId) - Number(a.amOrderId)), sort: s.sort })).sort((a, b) => b.sort - a.sort);
  const data = { name: me.n, seasons: list };
  histCache.set(ambKey(me), { at: Date.now(), data });
  return data;
}

/* ---------- internal notifications to Slack (Incoming Webhook) ----------
   Railway variables: SLACK_WEBHOOK_URL (from a Slack app's Incoming Webhooks, posts to one channel)
                      SLACK_NOTIFY (optional) which events, default "requests,uploads,pending"; add "orders" for every order */
const SLACK_URL = process.env.SLACK_WEBHOOK_URL || "";
const SLACK_ON = new Set((process.env.SLACK_NOTIFY || "requests,uploads,pending").split(",").map(x => x.trim().toLowerCase()).filter(Boolean));
if (!/(^|,)\s*-exchanges/.test(process.env.SLACK_NOTIFY || "")) SLACK_ON.add("exchanges");   // Flagship exchanges always ping (add "-exchanges" to SLACK_NOTIFY to stop)
const SITE = () => process.env.PUBLIC_URL || "https://jettyambassador.up.railway.app";
const slackEsc = v => String(v ?? "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
async function postSlack(text, blocks, attachments) {
  if (!SLACK_URL) return false;
  const r = await fetch(SLACK_URL, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ text, ...(blocks ? { blocks } : {}), ...(attachments ? { attachments } : {}) }) });
  if (!r.ok) throw new Error(`Slack ${r.status}: ${(await r.text()).slice(0, 200)}`);
  return true;
}
// Who gets @-mentioned per alert. Railway variable SLACK_MENTIONS overrides, e.g.
// "requests:U0C9M2Q15GC;uploads:U0C9M2Q15GC;pending:U0C9M2Q15GC,UM3REF944;orders:" (Slack member IDs; Jon = U0C9M2Q15GC, Arlynn = U0BPU0W4BCK, Jerm = U4UAC501F, Tyler = UM3REF944)
const SLACK_MENTIONS = (() => {
  const m = { requests: ["U0C9M2Q15GC", "U0BPU0W4BCK"], uploads: ["U0C9M2Q15GC", "U0BPU0W4BCK"], pending: ["U0C9M2Q15GC", "U0BPU0W4BCK", "U4UAC501F"], orders: ["U0C9M2Q15GC", "U0BPU0W4BCK", "U4UAC501F"], cutrun: ["UM3REF944"], exchanges: ["UM3REF944", "U0BPU0W4BCK"] };
  for (const part of String(process.env.SLACK_MENTIONS || "").split(";")) {
    const [k, v] = part.split(":"); if (!k || !(k.trim().toLowerCase() in m) || v === undefined) continue;
    m[k.trim().toLowerCase()] = v.split(",").map(x => x.trim()).filter(x => /^[UW][A-Z0-9]{6,}$/.test(x));
  }
  return m;
})();
function notify(kind, text, blocks, test, color) {
  if (!SLACK_URL || (!SLACK_ON.has(kind) && !(color && ["orders", "pending", "cutrun"].includes(kind)))) return;
  // Test activity (Sandbox, Jetty Admin) doesn't ping anyone, unless Railway variable SLACK_TAG_TESTS = 1 (for checking the tags).
  const who = test && process.env.SLACK_TAG_TESTS !== "1" ? [] : (SLACK_MENTIONS[kind] || []);
  const tag = who.map(id => `<@${id}>`).join(" ");
  if (tag) text = `${tag} ${text}`;
  if (color) {   // colored bar down the side of the message (red = over allowance)
    postSlack(text, tag ? [{ type: "section", text: { type: "mrkdwn", text: tag } }] : undefined, [{ color, blocks }])
      .catch(e => console.error(JSON.stringify({ event: "slack_failed", kind, error: e.message })));
    return;
  }
  if (tag) blocks = [{ type: "section", text: { type: "mrkdwn", text: tag } }, ...blocks];
  postSlack(text, blocks).catch(e => console.error(JSON.stringify({ event: "slack_failed", kind, error: e.message })));
}
const sDate = d => d ? new Date(String(d).slice(0, 10) + "T12:00:00").toLocaleDateString("en-US", { weekday: "short", month: "short", day: "numeric", year: "numeric" }) : "";
const fieldsBlock = rows => ({ type: "section", fields: rows.filter(x => x[1]).slice(0, 10).map(([k, v]) => ({ type: "mrkdwn", text: `*${slackEsc(k)}*\n${slackEsc(v)}` })) });
const ctx = t => ({ type: "context", elements: [{ type: "mrkdwn", text: t }] });

/* ---------- email templates (Jetty Admin → Email Templates), sent one-by-one from Jon's Gmail ---------- */
const TPL_FILE = () => path.join(DATA_DIR, "email-templates.json");
const DEFAULT_TEMPLATES = [
  { id: "welcome", name: "Welcome / your ambassador link", subject: "Your Jetty Ambassador page",
    body: "Hi {first_name},\n\nWelcome to Jetty Ambassador, your own page for everything ambassador-related with Jetty.\n\nFrom your page you can:\n- Upload the photos and video you shoot for us\n- Request gear for an upcoming shoot\n- See your past orders and track shipments\n\nYour personal link (just for you, please don't share it):\n{link}\n\nSite password: {password}\n\nAny questions, just reply to this email.\n\nThanks,\nJon" },
  { id: "order-time", name: "It's Time to Order Again", subject: "It's time to order your {season} gear",
    body: "Hi {first_name},\n\nThe {season} ambassador store is open! You have {allowance} to put toward this season's gear.\n\nOrder here with your personal link (it's only for you):\n{link}\n\nSite password: {password}\n\nPlease place your order by {deadline}.\n\nThanks,\nJon" },
  { id: "cut-notice", name: "Cut products removed (sent automatically)", subject: "A few items on your Jetty order are no longer in production",
    body: "Hi {first_name},\n\nHeads up: these items from your ambassador order are no longer in production, so we've taken them off your order:\n\n{removed_items}\n\nThat frees up {freed} of your allowance.\n\nTo pick out replacements, reach out to Jon (joncoen@jettylife.com) or Arlynn (arlynn@jettylife.com) and they'll help you find something that works.\n\nSorry for the switch-up.\n\nThanks,\nJon" },
  { id: "content", name: "Content reminder", subject: "Got any new Jetty shots?",
    body: "Hi {first_name},\n\nJust a reminder that you can upload photos and video from your shoots any time from your ambassador page, and request gear for upcoming shoots there too.\n\n{link}\n\nThanks,\nJon" },
];
function readTemplates() {
  const d = readJson(TPL_FILE(), null) || {};
  const templates = Array.isArray(d.templates) && d.templates.length ? d.templates : DEFAULT_TEMPLATES.map(t => ({ ...t }));
  if (!templates.some(t => t.id === "cut-notice")) templates.push({ ...DEFAULT_TEMPLATES.find(t => t.id === "cut-notice") });   // added later: make sure it's there
  return { templates, sends: Array.isArray(d.sends) ? d.sends : [] };
}
function writeTemplates(d) { writeJson(TPL_FILE(), { templates: d.templates, sends: d.sends.slice(-200) }); }
// Attachments: files kept on the Volume (/data/email-attachments/<id>), listed on the template as {id, name, type, size}.
const ATT_DIR = () => path.join(DATA_DIR, "email-attachments");
const ATT_MAX_TOTAL = 18 * 1024 * 1024;   // Gmail's limit is 25 MB per email; attachments grow about a third when sent
const attPath = id => path.join(ATT_DIR(), String(id).replace(/[^a-z0-9]/gi, ""));
function attFiles(t) { return (t.attachments || []).map(a => { try { return { ...a, data: fs.readFileSync(attPath(a.id)) }; } catch (e) { return null; } }).filter(Boolean); }
function dropAtts(list) { for (const a of list || []) { try { fs.unlinkSync(attPath(a.id)); } catch (e) {} } }
const PLACEHOLDERS = ["first_name", "name", "link", "password", "allowance", "season", "next_season", "deadline", "contact_name", "removed_items", "freed", "allowance_left"];
function fillTemplate(str, amb, extra = {}) {
  const v = { first_name: String(amb.n || "").replace(/[“"].*?[”"]\s*/g, "").split(" ")[0], name: amb.n, link: `${SITE()}/#${amb.code}`,
    password: SITE_PASSWORD || "(no password set)", allowance: amb.a != null ? "$" + Number(amb.a).toLocaleString("en-US", { maximumFractionDigits: 2 }) : "",
    season: SEASON.storeOpen === false ? (SEASON.nextSeason || SEASON.season) : SEASON.season, next_season: SEASON.nextSeason || "", deadline: SEASON.deadline || "the deadline we'll share soon",
    contact_name: "Jon Coen", removed_items: "- Example Tee, Navy, Size L ($34.00)", freed: "$34.00", allowance_left: "$250.00", ...extra };
  return String(str || "").replace(/\{(\w+)\}/g, (m, k) => (k in v ? String(v[k] ?? "") : m));
}
function emailHtml(text, link) {
  const esc = v => String(v).replace(/[&<>"]/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
  const lines = String(text).split("\n"), out = []; let list = [];
  const flush = () => { if (list.length) { out.push(`<ul style="margin:0 0 14px;padding-left:20px">${list.map(x => `<li style="margin:3px 0">${x}</li>`).join("")}</ul>`); list = []; } };
  const autolink = s => esc(s).replace(/(https?:\/\/[^\s<]+)/g, '<a href="$1" style="color:#43575E">$1</a>');
  let para = [];
  const pflush = () => { if (para.length) { out.push(`<p style="margin:0 0 14px;line-height:1.5">${para.join("<br>")}</p>`); para = []; } };
  for (const raw of lines) {
    const l = raw.trimEnd();
    if (!l.trim()) { pflush(); flush(); continue; }
    if (link && l.trim() === link) { pflush(); flush(); out.push(`<p style="margin:6px 0 18px"><a href="${esc(link)}" style="display:inline-block;background:#43575E;color:#fff;text-decoration:none;font-weight:bold;padding:12px 22px;border-radius:6px">Open your Jetty Ambassador page</a><br><span style="font-size:12px;color:#5b6b71">${esc(link)}</span></p>`); continue; }
    if (/^\s*[-•]\s+/.test(l)) { pflush(); list.push(autolink(l.replace(/^\s*[-•]\s+/, ""))); continue; }
    flush(); para.push(autolink(l));
  }
  pflush(); flush();
  return `<div style="font-family:Arial,Helvetica,sans-serif;font-size:15px;color:#0d0f10;max-width:560px">
    <div style="background:#43575E;color:#fff;padding:14px 18px;font-weight:bold;letter-spacing:.12em;font-size:13px">JETTY AMBASSADOR</div>
    <div style="padding:18px 4px 4px">${out.join("")}</div></div>`;
}
function renderTemplate(t, amb, extra = {}) {
  const subject = fillTemplate(t.subject, amb, extra), text = fillTemplate(t.body, amb, extra);
  return { subject, text, html: emailHtml(text, `${SITE()}/#${amb.code}`) };
}
// When an ambassador changes their email on the site, emails go to the new address (kept in /data/email-overrides.json).
const EMAIL_FILE = () => path.join(DATA_DIR, "email-overrides.json");
function readEmailOverrides() { try { return JSON.parse(fs.readFileSync(EMAIL_FILE(), "utf8")); } catch (e) { return {}; } }
function setEmailOverride(id, email) { const m = readEmailOverrides(); m[id] = email; fs.mkdirSync(DATA_DIR, { recursive: true }); fs.writeFileSync(EMAIL_FILE(), JSON.stringify(m, null, 1)); }
const ambEmails = a => String(a.e || "").split(/[,;\s]+/).filter(x => /@/.test(x));

/* ---------- photoshoot gear requests ---------- */
// Stored as JSON on disk. On Railway attach a Volume mounted at /data so requests survive redeploys.
const DATA_DIR = process.env.DATA_DIR || (fs.existsSync("/data") ? "/data" : path.join(ROOT, "data"));
const REQ_FILE = path.join(DATA_DIR, "gear-requests.json");
const GEAR = ["Swim", "Walkshorts", "Tees", "Wovens / Button-ups", "Polos & Knits", "Hoodies & Sweatshirts", "Flannels", "Jackets", "Hats", "Accessories"];
function readRequests() { try { return JSON.parse(fs.readFileSync(REQ_FILE, "utf8")); } catch (e) { return []; } }
function writeRequests(list) {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  const tmp = REQ_FILE + ".tmp"; fs.writeFileSync(tmp, JSON.stringify(list, null, 1)); fs.renameSync(tmp, REQ_FILE);
}
const clip = (v, n) => String(v || "").replace(/[\u0000-\u001f]/g, " ").trim().slice(0, n);
const isDate = v => /^\d{4}-\d{2}-\d{2}$/.test(String(v || ""));
function newRequest(me, f) {
  const gear = (Array.isArray(f.gear) ? f.gear : []).filter(g => GEAR.includes(g));
  const other = clip(f.other, 200);
  const r = {
    id: "REQ-" + Date.now().toString(36).toUpperCase() + crypto.randomBytes(2).toString("hex").toUpperCase(),
    at: new Date().toISOString(), status: "Open", test: !!me.t,
    who: { id: me.id, n: me.n, e: me.e, amc: me.amc || "" },
    location: clip(f.location, 200), shootDate: isDate(f.shootDate) ? f.shootDate : "", needBy: isDate(f.needBy) ? f.needBy : "",
    gear, other, sizes: clip(f.sizes, 300), notes: clip(f.notes, 1500),
  };
  if (!r.location) throw Object.assign(new Error("Add where the shoot is taking place."), { status: 400 });
  if (!r.needBy) throw Object.assign(new Error("Add the date you need the gear by."), { status: 400 });
  if (!r.gear.length && !r.other) throw Object.assign(new Error("Choose at least one kind of gear."), { status: 400 });
  const list = readRequests(); list.push(r); writeRequests(list);
  console.log(JSON.stringify({ event: "gear_request", id: r.id, who: r.who.n, needBy: r.needBy, gear: r.gear, other: r.other }));
  // Internal notice goes to Slack. Never blocks the request.
  const gearTxt = r.gear.concat(r.other ? ["Other: " + r.other] : []).join(", ");
  notify("requests", `${r.test ? "[TEST] " : ""}Gear request from ${r.who.n}: need by ${sDate(r.needBy)}`, [
    { type: "header", text: { type: "plain_text", text: `${r.test ? "[TEST] " : ""}Photo gear request` } },
    { type: "section", text: { type: "mrkdwn", text: `*${slackEsc(r.who.n)}* needs gear for a shoot at *${slackEsc(r.location)}*` } },
    fieldsBlock([["Need by", sDate(r.needBy)], ["Shoot date", sDate(r.shootDate)], ["Gear", gearTxt], ["Sizes", r.sizes], ["Email", r.who.e], ["AM customer", r.who.amc]]),
    ...(r.notes ? [{ type: "section", text: { type: "mrkdwn", text: `*Notes*\n${slackEsc(r.notes)}` } }] : []),
    { type: "actions", elements: [{ type: "button", style: "primary", text: { type: "plain_text", text: "Open request" }, url: `${SITE()}/#${r.id}` }] },
    ctx(`Request ${r.id} · Opens in Jetty Ambassador on a device where the Jetty Admin link has been used`),
  ], r.test);
  // Optional email copy (only if REQUEST_EMAIL_TO is set in Railway and Jon's Gmail is connected).
  if (process.env.REQUEST_EMAIL_TO && mailReady()) {
    const m = gearRequestEmail(r, process.env.PUBLIC_URL || "https://jettyambassador.up.railway.app");
    sendMail({ to: MAIL_TO, replyTo: r.who.e, ...m })
      .then(id => { const all = readRequests(), x = all.find(q => q.id === r.id); if (x) { x.emailed = new Date().toISOString(); writeRequests(all); } })
      .catch(e => console.error(JSON.stringify({ event: "gear_request_email_failed", id: r.id, error: e.message })));
  }
  return r;
}

/* ---------- content uploads to Google Drive ----------
   Railway variables:
     GOOGLE_SERVICE_ACCOUNT_JSON  the service account's JSON key (whole file contents)
     DRIVE_ROOT_FOLDER_ID         folder that holds one folder per ambassador (default: Jetty's Fileshare folder)
   Layout: <root>/<Ambassador Name>/<YYYY-MM-DD> - <Description>/  (files + "Upload info.txt")
   Files go straight from the ambassador's browser to Google (resumable upload sessions), not through this server. */
const DRIVE_ROOT = process.env.DRIVE_ROOT_FOLDER_ID || "1ff5nCjSfAlN_j7ZH76BodiezKfJsWdHv";
let SA = null; try { if (process.env.GOOGLE_SERVICE_ACCOUNT_JSON) SA = JSON.parse(process.env.GOOGLE_SERVICE_ACCOUNT_JSON); } catch (e) { console.error("GOOGLE_SERVICE_ACCOUNT_JSON is not valid JSON"); }
let gTok = { token: "", exp: 0 };
const GAPI = process.env.GOOGLE_API_BASE || "https://www.googleapis.com/", GTOKEN = process.env.GOOGLE_TOKEN_URL || "https://oauth2.googleapis.com/token";
/* Upload as a real Google account (Tyler's), approved once through "Connect Google Drive" on the admin profile.
   Railway variables: GOOGLE_OAUTH_CLIENT_ID, GOOGLE_OAUTH_CLIENT_SECRET (from an OAuth client of type "Web application"
   with redirect URI https://<site>/api/google/callback). The approval is saved on the Volume (/data/google-oauth.json).
   Falls back to the service account only if no account is connected. */
const GO = { id: process.env.GOOGLE_OAUTH_CLIENT_ID || "", secret: process.env.GOOGLE_OAUTH_CLIENT_SECRET || "" };
const OAUTH_FILE = () => path.join(DATA_DIR, "google-oauth.json");
const oauthSaved = () => { try { return JSON.parse(fs.readFileSync(OAUTH_FILE(), "utf8")); } catch (e) { return process.env.GOOGLE_OAUTH_REFRESH_TOKEN ? { refresh_token: process.env.GOOGLE_OAUTH_REFRESH_TOKEN, email: "" } : null; } };
const googleMode = () => (GO.id && GO.secret && oauthSaved()?.refresh_token) ? "account" : SA ? "service" : "";
const googleReady = () => !!googleMode();
async function googleToken() {
  const mode = googleMode();
  if (!mode) throw Object.assign(new Error("Uploads aren't switched on yet."), { status: 503 });
  if (gTok.token && gTok.mode === mode && Date.now() < gTok.exp - 60000) return gTok.token;
  if (mode === "account") {
    const r = await fetch(GTOKEN, { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ grant_type: "refresh_token", refresh_token: oauthSaved().refresh_token, client_id: GO.id, client_secret: GO.secret }).toString() });
    const j = await r.json().catch(() => ({}));
    if (!r.ok || !j.access_token) throw new Error("Google sign-in failed: " + JSON.stringify(j).slice(0, 200));
    gTok = { token: j.access_token, exp: Date.now() + (j.expires_in || 3600) * 1000, mode };
    return gTok.token;
  }
  const now = Math.floor(Date.now() / 1000), b64 = o => Buffer.from(JSON.stringify(o)).toString("base64url");
  const unsigned = b64({ alg: "RS256", typ: "JWT" }) + "." + b64({ iss: SA.client_email, scope: "https://www.googleapis.com/auth/drive", aud: "https://oauth2.googleapis.com/token", iat: now, exp: now + 3600 });
  const jwt = unsigned + "." + crypto.createSign("RSA-SHA256").update(unsigned).sign(SA.private_key, "base64url");
  const r = await fetch(GTOKEN, { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: "grant_type=" + encodeURIComponent("urn:ietf:params:oauth:grant-type:jwt-bearer") + "&assertion=" + jwt });
  const j = await r.json().catch(() => ({}));
  if (!r.ok || !j.access_token) throw new Error("Google sign-in failed: " + JSON.stringify(j).slice(0, 200));
  gTok = { token: j.access_token, exp: Date.now() + (j.expires_in || 3600) * 1000, mode };
  return gTok.token;
}
const oauthStates = new Map(); // state -> {exp, kind}
function siteUrl(req) { return process.env.PUBLIC_URL || `https://${req.headers.host}`; }
// kind "drive" = Tyler's account for uploads; kind "gmail" = Jon's account for sending notification emails.
const MAIL_FROM = process.env.MAIL_FROM || "joncoen@jettylife.com";
const CONNECT = {
  drive: { scope: "https://www.googleapis.com/auth/drive openid email", hint: process.env.GOOGLE_UPLOAD_ACCOUNT || "tyler@jettylife.com", file: () => OAUTH_FILE() },
  gmail: { scope: "https://www.googleapis.com/auth/gmail.send openid email", hint: MAIL_FROM, file: () => path.join(DATA_DIR, "google-gmail.json") },
};
function connectUrl(req, kind = "drive") {
  const c = CONNECT[kind], state = crypto.randomBytes(16).toString("hex"); oauthStates.set(state, { exp: Date.now() + 10 * 60000, kind });
  return "https://accounts.google.com/o/oauth2/v2/auth?" + new URLSearchParams({ client_id: GO.id, redirect_uri: siteUrl(req) + "/api/google/callback",
    response_type: "code", scope: c.scope, access_type: "offline", prompt: "consent", login_hint: c.hint, state }).toString();
}
async function finishConnect(req, url) {
  const state = url.searchParams.get("state"), code = url.searchParams.get("code"), st = oauthStates.get(state || "");
  if (!st || !(st.exp > Date.now())) throw new Error("This approval link expired. Go back to the admin profile and click Connect again.");
  oauthStates.delete(state);
  if (url.searchParams.get("error")) throw new Error("Google approval was cancelled (" + url.searchParams.get("error") + ").");
  const r = await fetch(GTOKEN, { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ grant_type: "authorization_code", code, redirect_uri: siteUrl(req) + "/api/google/callback", client_id: GO.id, client_secret: GO.secret }).toString() });
  const j = await r.json().catch(() => ({}));
  if (!r.ok || !j.refresh_token) throw new Error("Google didn't return a long-term approval: " + JSON.stringify(j).slice(0, 200));
  let email = ""; try { email = JSON.parse(Buffer.from(String(j.id_token).split(".")[1], "base64url").toString()).email || ""; } catch (e) {}
  writeJson(CONNECT[st.kind].file(), { refresh_token: j.refresh_token, email, at: new Date().toISOString() });
  if (st.kind === "drive") gTok = { token: "", exp: 0 }; else mTok = { token: "", exp: 0 };
  console.log(JSON.stringify({ event: "google_connected", kind: st.kind, email }));
  return { email, kind: st.kind };
}

/* ---------- email (Gmail API, sent as the connected sender, e.g. joncoen@jettylife.com) ---------- */
const MAIL_TO = (process.env.REQUEST_EMAIL_TO || MAIL_FROM).split(",").map(x => x.trim()).filter(Boolean);
let mTok = { token: "", exp: 0 };
const mailSaved = () => readJson(CONNECT.gmail.file(), null);
const mailReady = () => !!(GO.id && GO.secret && mailSaved()?.refresh_token);
async function mailToken() {
  if (!mailReady()) throw new Error("Email isn't connected yet.");
  if (mTok.token && Date.now() < mTok.exp - 60000) return mTok.token;
  const r = await fetch(GTOKEN, { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ grant_type: "refresh_token", refresh_token: mailSaved().refresh_token, client_id: GO.id, client_secret: GO.secret }).toString() });
  const j = await r.json().catch(() => ({}));
  if (!r.ok || !j.access_token) throw new Error("Gmail sign-in failed: " + JSON.stringify(j).slice(0, 200));
  mTok = { token: j.access_token, exp: Date.now() + (j.expires_in || 3600) * 1000 };
  return mTok.token;
}
const hdr = v => /[^\x20-\x7e]/.test(v) ? "=?UTF-8?B?" + Buffer.from(v).toString("base64") + "?=" : v;
const b64lines = buf => Buffer.from(buf).toString("base64").replace(/.{76}/g, "$&\r\n");
async function sendMail({ to, subject, text, html, replyTo, attachments = [] }) {
  const from = mailSaved()?.email || MAIL_FROM, b = "jasmail" + crypto.randomBytes(6).toString("hex"), mx = "jasmix" + crypto.randomBytes(6).toString("hex");
  const alt = [
    `--${b}`, "Content-Type: text/plain; charset=UTF-8", "Content-Transfer-Encoding: base64", "", b64lines(text),
    `--${b}`, "Content-Type: text/html; charset=UTF-8", "Content-Transfer-Encoding: base64", "", b64lines(html || text), `--${b}--`];
  const head = [`From: ${hdr("Jetty Ambassador")} <${from}>`, `To: ${[].concat(to).join(", ")}`, ...(replyTo ? [`Reply-To: ${replyTo}`] : []),
    `Subject: ${hdr(subject)}`, "MIME-Version: 1.0"];
  const msg = (attachments.length
    ? [...head, `Content-Type: multipart/mixed; boundary="${mx}"`, "", `--${mx}`, `Content-Type: multipart/alternative; boundary="${b}"`, "", ...alt,
       ...attachments.flatMap(a => [`--${mx}`, `Content-Type: ${a.type || "application/octet-stream"}; name="${hdr(a.name)}"`,
         `Content-Disposition: attachment; filename="${hdr(a.name)}"`, "Content-Transfer-Encoding: base64", "", b64lines(a.data)]), `--${mx}--`]
    : [...head, `Content-Type: multipart/alternative; boundary="${b}"`, "", ...alt]).join("\r\n");
  // Media upload takes messages up to 35 MB (the plain JSON send is limited to a few MB).
  const r = await fetch((process.env.GMAIL_API_BASE || "https://gmail.googleapis.com/") + "upload/gmail/v1/users/me/messages/send?uploadType=media", {
    method: "POST", headers: { Authorization: "Bearer " + await mailToken(), "Content-Type": "message/rfc822" }, body: msg });
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(`Gmail ${r.status}: ${JSON.stringify(j.error || j).slice(0, 300)}`);
  return j.id;
}
const escH = v => String(v ?? "").replace(/[&<>"]/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
function gearRequestEmail(r, site) {
  const nice = d => d ? new Date(d + "T12:00:00").toLocaleDateString("en-US", { weekday: "short", month: "short", day: "numeric", year: "numeric" }) : "";
  const gear = r.gear.concat(r.other ? ["Other: " + r.other] : []).join(", ");
  const rows = [["Ambassador", r.who.n], ["Email", r.who.e], ["AM customer", r.who.amc], ["Shoot location", r.location], ["Need gear by", nice(r.needBy)],
    ["Shoot date", nice(r.shootDate)], ["Gear", gear], ["Sizes", r.sizes], ["Notes", r.notes], ["Request ID", r.id]].filter(x => x[1]);
  const subject = `${r.test ? "[TEST] " : ""}Gear request: ${r.who.n} – need by ${nice(r.needBy)}`;
  const text = `New photoshoot gear request${r.test ? " (TEST)" : ""}\n\n` + rows.map(([k, v]) => `${k}: ${v}`).join("\n")
    + `\n\nManage it in Jetty Ambassador: Jetty Admin profile → Photo Gear Requests\n${site}`;
  const html = `<div style="font-family:Arial,sans-serif;font-size:14px;color:#0d0f10;max-width:560px">
    <div style="background:#43575E;color:#fff;padding:14px 18px;font-weight:bold;letter-spacing:.06em">JETTY AMBASSADOR · GEAR REQUEST${r.test ? " (TEST)" : ""}</div>
    <table style="border-collapse:collapse;width:100%;margin:10px 0">${rows.map(([k, v]) => `<tr><td style="padding:7px 10px;color:#5b6b71;border-bottom:1px solid #e3e9eb;white-space:nowrap;vertical-align:top">${escH(k)}</td><td style="padding:7px 10px;border-bottom:1px solid #e3e9eb">${escH(v).replace(/\n/g, "<br>")}</td></tr>`).join("")}</table>
    <p style="color:#5b6b71">Reply to this email to reach ${escH(r.who.n)} directly. Update the status in Jetty Ambassador under Jetty Admin → Photo Gear Requests.</p></div>`;
  return { subject, text, html };
}
async function gdrive(pathAndQuery, opts = {}) {
  const r = await fetch(GAPI + pathAndQuery, { ...opts, headers: { Authorization: "Bearer " + await googleToken(), ...(opts.headers || {}) } });
  if (opts.raw) return r;
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(`Drive ${r.status}: ${JSON.stringify(j.error || j).slice(0, 300)}`);
  return j;
}
const ALL = "supportsAllDrives=true&includeItemsFromAllDrives=true";
const folderName = s => String(s || "").replace(/[\/\\:*?"<>|]/g, " ").replace(/\s+/g, " ").trim().slice(0, 120);
async function findFolder(name, parent) {
  const q = `name = '${name.replace(/\\/g, "\\\\").replace(/'/g, "\\'")}' and '${parent}' in parents and mimeType = 'application/vnd.google-apps.folder' and trashed = false`;
  const j = await gdrive(`drive/v3/files?${ALL}&corpora=allDrives&fields=files(id,name)&q=${encodeURIComponent(q)}`);
  return (j.files || [])[0] || null;
}
async function folderHasMedia(id) {     // anything in it besides "Upload info.txt"?
  const q = `'${id}' in parents and trashed = false and name != 'Upload info.txt'`;
  const j = await gdrive(`drive/v3/files?${ALL}&corpora=allDrives&pageSize=1&fields=files(id)&q=${encodeURIComponent(q)}`);
  return (j.files || []).length > 0;
}
async function trashFile(id) {
  return gdrive(`drive/v3/files/${id}?supportsAllDrives=true&fields=id`, { method: "PATCH", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ trashed: true }) });
}
async function makeFolder(name, parent) {
  return gdrive(`drive/v3/files?supportsAllDrives=true&fields=id,name,webViewLink`, { method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ name, mimeType: "application/vnd.google-apps.folder", parents: [parent] }) });
}
const FOLDERS_FILE = () => path.join(DATA_DIR, "drive-folders.json");
function readJson(f, d) { try { return JSON.parse(fs.readFileSync(f, "utf8")); } catch (e) { return d; } }
function writeJson(f, v) { fs.mkdirSync(DATA_DIR, { recursive: true }); fs.writeFileSync(f + ".tmp", JSON.stringify(v, null, 1)); fs.renameSync(f + ".tmp", f); }
// A: one folder per ambassador, created the first time and reused after that (remembered by ambassador id).
async function ambassadorFolder(me) {
  const map = readJson(FOLDERS_FILE(), {});
  if (map[me.id]) {
    try { const f = await gdrive(`drive/v3/files/${map[me.id]}?supportsAllDrives=true&fields=id,trashed`); if (!f.trashed) return map[me.id]; } catch (e) {}
  }
  const name = folderName(me.n);
  const f = (await findFolder(name, DRIVE_ROOT)) || (await makeFolder(name, DRIVE_ROOT));
  map[me.id] = f.id; writeJson(FOLDERS_FILE(), map);
  return f.id;
}
async function uploadText(name, parent, text, fileId) {
  const boundary = "jas" + crypto.randomBytes(8).toString("hex");
  const meta = fileId ? {} : { name, parents: [parent], mimeType: "text/plain" };
  const body = `--${boundary}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n${JSON.stringify(meta)}\r\n--${boundary}\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n${text}\r\n--${boundary}--`;
  return gdrive(`upload/drive/v3/files${fileId ? "/" + fileId : ""}?uploadType=multipart&supportsAllDrives=true&fields=id`,
    { method: fileId ? "PATCH" : "POST", headers: { "Content-Type": `multipart/related; boundary=${boundary}` }, body });
}
async function resumableSession(file, parent, origin) {
  const r = await gdrive(`upload/drive/v3/files?uploadType=resumable&supportsAllDrives=true&fields=id,name,size`, { raw: true, method: "POST",
    headers: { "Content-Type": "application/json; charset=UTF-8", "X-Upload-Content-Type": file.type || "application/octet-stream",
               "X-Upload-Content-Length": String(file.size), ...(origin ? { Origin: origin } : {}) },
    body: JSON.stringify({ name: folderName(file.name) || "upload", parents: [parent] }) });
  if (!r.ok) throw new Error(`Drive upload session ${r.status}: ${(await r.text()).slice(0, 200)}`);
  return r.headers.get("location");
}
const UPLOADS_FILE = () => path.join(DATA_DIR, "uploads.json");
// Plain-English cause for the common Google setup problems (shown to staff and test accounts only).
function explainDrive(msg) {
  const m = String(msg || "");
  if (/switched on/i.test(m) || !googleReady()) return GO.id ? "No Google account is connected yet. On the Jetty Admin profile, open Upload Content and click Connect Google Drive." : "Google isn't set up yet: add GOOGLE_OAUTH_CLIENT_ID and GOOGLE_OAUTH_CLIENT_SECRET in Railway.";
  if (googleMode() === "account" && /sign-in failed|invalid_grant/i.test(m)) return "The Google approval expired or was removed. On the Jetty Admin profile, click Connect Google Drive again.";
  if (/sign-in failed|invalid_grant|invalid_client|PEM|DECODER|asn1|private key/i.test(m)) return "Google rejected the service account key. Re-paste the whole JSON file into GOOGLE_SERVICE_ACCOUNT_JSON (or make a new key).";
  if (/accessNotConfigured|has not been used|is disabled|SERVICE_DISABLED/i.test(m)) return "The Google Drive API isn't enabled in the Cloud project. APIs & Services → Library → Google Drive API → Enable.";
  if (/storageQuotaExceeded|storage quota|do not have storage/i.test(m)) return "The folder is in someone's My Drive. Service accounts can only upload into a Shared Drive. Use a folder inside a Shared Drive.";
  if (/404|notFound|File not found/i.test(m)) return `The upload account can't see the folder (${DRIVE_ROOT}). Share it with ${SA && SA.client_email} as Content manager or Editor.`;
  if (/403|insufficient|forbidden|permission/i.test(m)) return `The upload account can see the folder but can't add to it. Give ${SA && SA.client_email} Content manager (or Editor) access.`;
  return m.slice(0, 300);
}
async function driveCheck() {
  try {
    const f = await gdrive(`drive/v3/files/${DRIVE_ROOT}?supportsAllDrives=true&fields=id,name,driveId,capabilities(canAddChildren)`);
    const mode = googleMode(), canAdd = !!(f.capabilities && f.capabilities.canAddChildren);
    return { ok: true, mode, account: mode === "account" ? oauthSaved().email : SA && SA.client_email, folder: f.name, sharedDrive: !!f.driveId, canAdd,
      problem: !canAdd ? (mode === "account" ? `${oauthSaved().email || "The connected account"} needs Editor access to the folder.` : explainDrive("403"))
        : (!f.driveId && mode === "service") ? explainDrive("storageQuotaExceeded") : null };
  } catch (e) { return { ok: false, problem: explainDrive(e.message), detail: e.message.slice(0, 300) }; }
}
const usDate = iso => { const m = String(iso || "").match(/^(\d{4})-(\d{2})-(\d{2})$/); return m ? `${m[2]}/${m[3]}/${m[1]}` : ""; };
const todayET = () => new Date().toLocaleDateString("en-CA", { timeZone: "America/New_York" }); // YYYY-MM-DD
// Labeled lines first, in the order the Jetty media library reads them (see Ambassador Form Build.md).
function uploadInfo(me, f, files, status) {
  const L = [
    `Name: ${me.n}`,
    `Date of Upload: ${usDate(f.uploadDate)}`,
    `Date of Shoot: ${usDate(f.shootDate)}`,
    `Description: ${f.desc}`,
    `Location: ${f.location}`,
    `Photo: ${f.photo ? "yes" : "no"}`,
    `Video: ${f.video ? "yes" : "no"}`,
    `Is there Jetty product in photos? ${f.product === "Yes" ? "yes" : "no"}`,
    `Photographer: ${f.photographer}`,
    `Who is in the photos: ${f.people || ""}`,
    `Shoot Notes: ${String(f.notes || "").replace(/\r?\n/g, " ").trim()}`,
    "",
    "---",
    `Ambassador email: ${me.e || ""}`,
    `Submitted: ${new Date().toLocaleString("en-US", { timeZone: "America/New_York" })} ET`,
    `Files (${files.length}):`, ...files.map(x => `- ${x.name} (${(x.size / 1048576).toFixed(1)} MB)${x.status ? " - " + x.status : ""}`),
  ];
  if (status) L.push("", status);
  return L.join("\n");
}

/* Suggestions for Location / Photographer: the Jetty media library's published list + anything uploaded here. */
const OPTIONS_URL = process.env.MEDIA_OPTIONS_URL || "https://jetty-media-library.netlify.app/ambassador-options.json";
let optCache = { at: 0, data: { locations: [], photographers: [], people: [] } };
async function uploadOptions() {
  if (Date.now() - optCache.at < 10 * 60000) return optCache.data;
  const tally = { locations: new Map(), photographers: new Map(), people: new Map() };
  const add = (kind, name, uses = 1, last = "") => {
    const n = String(name || "").replace(/\s+/g, " ").trim(); if (!n) return;
    const k = n.toLowerCase(), cur = tally[kind].get(k);
    if (cur) { cur.uses += uses; if (last > cur.last) cur.last = last; } else tally[kind].set(k, { name: n, uses, last });
  };
  try {
    const r = await fetch(OPTIONS_URL, { headers: { "User-Agent": UA } });
    if (r.ok) { const j = await r.json(); for (const k of ["locations", "photographers", "people"]) for (const x of (j[k] || [])) add(k, x.name, Number(x.uses) || 1, x.last || "");
      for (const n of (j.ambassadors || [])) add("people", typeof n === "string" ? n : n.name, 1, ""); }
  } catch (e) { console.error(JSON.stringify({ event: "media_options_unreachable", error: e.message })); }
  for (const u of readJson(UPLOADS_FILE(), [])) { if (u.test) continue; add("locations", u.form.location, 1, u.form.shootDate || ""); add("photographers", u.form.photographer, 1, u.form.shootDate || "");
    add("people", u.who.n, 1, u.form.shootDate || "");
    for (const n of String(u.form.people || "").split(/\s*,\s*/)) add("people", n, 1, u.form.shootDate || ""); }
  for (const [k, v] of tally.photographers) if (!tally.people.has(k)) tally.people.set(k, { ...v, uses: 0 });   // photographers are often in shots too
  const sorted = m => [...m.values()].sort((a, b) => b.uses - a.uses || String(b.last).localeCompare(String(a.last))).map(x => x.name);
  optCache = { at: Date.now(), data: { locations: sorted(tally.locations), photographers: sorted(tally.photographers), people: sorted(tally.people) } };
  return optCache.data;
}
async function startUpload(me, form, files, origin) {
  const f = {
    uploadDate: todayET(), shootDate: isDate(form.shootDate) ? form.shootDate : "", desc: clip(form.desc, 12), location: clip(form.location, 500),
    photo: !!form.photo, video: !!form.video, product: form.product === "Yes" ? "Yes" : form.product === "No" ? "No" : "",
    photographer: clip(form.photographer, 120), notes: clip(form.notes, 5000),
    people: String(form.people || "").split(",").map(x => clip(x, 80)).filter(Boolean).slice(0, 30).join(", "),
  };
  if (!f.shootDate) throw Object.assign(new Error("Pick the Date of Shoot from the calendar."), { status: 400 });
  if (f.shootDate > f.uploadDate) throw Object.assign(new Error("The Date of Shoot can't be after today."), { status: 400 });
  if (!f.desc) throw Object.assign(new Error("Add a short description (12 characters max)."), { status: 400 });
  if (!f.location) throw Object.assign(new Error("Add the location."), { status: 400 });
  if (!f.photo && !f.video) throw Object.assign(new Error("Check Photo, Video, or both."), { status: 400 });
  if (!f.product) throw Object.assign(new Error("Answer whether there's Jetty product in the photos."), { status: 400 });
  if (!f.photographer) throw Object.assign(new Error("Add the photographer or videographer's name."), { status: 400 });
  const list = (Array.isArray(files) ? files : []).slice(0, 200).map((x, i) => ({ i, name: String(x.name || "file").slice(0, 200), size: Math.max(0, Number(x.size) || 0), type: String(x.type || "") }))
    .map(x => ({ ...x, type: x.type || (/\.(jpe?g)$/i.test(x.name) ? "image/jpeg" : /\.png$/i.test(x.name) ? "image/png" : /\.(heic|heif)$/i.test(x.name) ? "image/heic"
      : /\.(dng|cr2|cr3|nef|arw|raf|orf|rw2)$/i.test(x.name) ? "image/x-raw" : /\.(mov)$/i.test(x.name) ? "video/quicktime" : /\.(mp4|m4v)$/i.test(x.name) ? "video/mp4" : "") }))
    .filter(x => x.size > 0 && /^(image|video)\//.test(x.type));
  if (!list.length) throw Object.assign(new Error("Add at least one photo or video."), { status: 400 });
  const amb = await ambassadorFolder(me);
  // B: "<date> - <description>" subfolder; a second upload with the same name gets " (2)", " (3)"...
  let base = folderName(`${f.shootDate} - ${f.desc}`), name = base, n = 2;
  // A same-name folder holding no photos/videos (left by an upload that failed or was abandoned) is removed and
  // made fresh; one with real files keeps it, and this upload gets " (2)", " (3)"…
  for (;;) {
    const ex = await findFolder(name, amb); if (!ex) break;
    if (!(await folderHasMedia(ex.id))) {
      await trashFile(ex.id);
      const all0 = readJson(UPLOADS_FILE(), []); writeJson(UPLOADS_FILE(), all0.filter(r => r.folder.id !== ex.id));
      console.log(JSON.stringify({ event: "empty_upload_folder_replaced", folder: name }));
      break;
    }
    name = `${base} (${n++})`;
  }
  const sub = await makeFolder(name, amb);
  // C: the form answers as a text file in the folder
  const info = await uploadText("Upload info.txt", sub.id, uploadInfo(me, f, list));
  optCache.at = 0;
  const sessions = [];
  for (const x of list) sessions.push({ i: x.i, name: x.name, url: await resumableSession(x, sub.id, origin) });
  const rec = { id: "UP-" + Date.now().toString(36).toUpperCase(), at: new Date().toISOString(), test: !!me.t, who: { id: me.id, n: me.n, e: me.e },
    form: f, folder: { id: sub.id, name, url: sub.webViewLink || `https://drive.google.com/drive/folders/${sub.id}` }, infoId: info.id, files: list, done: false };
  const all = readJson(UPLOADS_FILE(), []); all.push(rec); writeJson(UPLOADS_FILE(), all);
  console.log(JSON.stringify({ event: "upload_started", id: rec.id, who: me.n, folder: name, files: list.length }));
  return { uploadId: rec.id, folder: rec.folder.name, sessions };
}
async function finishUpload(me, id, results) {
  const all = readJson(UPLOADS_FILE(), []), rec = all.find(r => r.id === id && r.who.id === me.id);
  if (!rec) throw Object.assign(new Error("Upload not found."), { status: 404 });
  const ok = new Set((Array.isArray(results) ? results : []).filter(r => r && r.ok).map(r => Number(r.i)));
  rec.files = rec.files.map(x => ({ ...x, status: ok.has(x.i) ? "uploaded" : "NOT uploaded" }));
  rec.done = true; rec.uploaded = rec.files.filter(x => x.status === "uploaded").length;
  const missing = rec.files.length - rec.uploaded;
  if (!rec.uploaded) {          // nothing made it: delete the empty folder so the next try recreates it under the same name
    try { await trashFile(rec.folder.id); } catch (e) { console.error(JSON.stringify({ event: "empty_folder_delete_failed", error: e.message })); }
    writeJson(UPLOADS_FILE(), all.filter(r => r.id !== id));
    console.log(JSON.stringify({ event: "upload_failed_folder_removed", id, folder: rec.folder.name }));
    return { uploaded: 0, missing, folder: rec.folder.name, removed: true };
  }
  try { await uploadText("Upload info.txt", null, uploadInfo(me, rec.form, rec.files, missing ? `${missing} file(s) did not finish uploading.` : "All files uploaded."), rec.infoId); }
  catch (e) { console.error(JSON.stringify({ event: "upload_info_update_failed", error: e.message })); }
  writeJson(UPLOADS_FILE(), all);
  console.log(JSON.stringify({ event: "upload_finished", id, uploaded: rec.uploaded, missing }));
  const photos = rec.files.filter(x => x.status === "uploaded" && /^image\//.test(x.type)).length, videos = rec.files.filter(x => x.status === "uploaded" && /^video\//.test(x.type)).length;
  const gb = rec.files.filter(x => x.status === "uploaded").reduce((t, x) => t + x.size, 0) / 1073741824;
  notify("uploads", `${rec.test ? "[TEST] " : ""}New content from ${me.n}: ${rec.folder.name}`, [
    { type: "header", text: { type: "plain_text", text: `${rec.test ? "[TEST] " : ""}New ambassador content` } },
    { type: "section", text: { type: "mrkdwn", text: `*${slackEsc(me.n)}* uploaded *${slackEsc(rec.folder.name)}*` },
      accessory: { type: "button", text: { type: "plain_text", text: "Open folder" }, url: rec.folder.url } },
    { type: "actions", elements: [{ type: "button", text: { type: "plain_text", text: "View in Jetty Ambassador" }, url: `${SITE()}/#${rec.id}` }] },
    fieldsBlock([["Files", `${photos} photo${photos === 1 ? "" : "s"}, ${videos} video${videos === 1 ? "" : "s"} (${gb >= 1 ? gb.toFixed(1) + " GB" : Math.round(gb * 1024) + " MB"})`],
      ["Shoot date", sDate(rec.form.shootDate)], ["Location", rec.form.location], ["Shot by", rec.form.photographer], ["In the shots", rec.form.people], ["Jetty product", rec.form.product]]),
    ...(rec.form.notes ? [{ type: "section", text: { type: "mrkdwn", text: `*Shoot notes*\n${slackEsc(rec.form.notes)}` } }] : []),
    ...(missing ? [ctx(`:warning: ${missing} file(s) didn't finish uploading.`)] : []),
  ], rec.test);
  return { uploaded: rec.uploaded, missing, folder: rec.folder.name };
}

/* ---------- place suggestions for the Location field (OpenStreetMap data via Photon; no key needed) ---------- */
const placeCache = new Map(); // query -> {at, list}
const US = { "Alabama":"AL","Alaska":"AK","Arizona":"AZ","Arkansas":"AR","California":"CA","Colorado":"CO","Connecticut":"CT","Delaware":"DE","Florida":"FL","Georgia":"GA","Hawaii":"HI","Idaho":"ID","Illinois":"IL","Indiana":"IN","Iowa":"IA","Kansas":"KS","Kentucky":"KY","Louisiana":"LA","Maine":"ME","Maryland":"MD","Massachusetts":"MA","Michigan":"MI","Minnesota":"MN","Mississippi":"MS","Missouri":"MO","Montana":"MT","Nebraska":"NE","Nevada":"NV","New Hampshire":"NH","New Jersey":"NJ","New Mexico":"NM","New York":"NY","North Carolina":"NC","North Dakota":"ND","Ohio":"OH","Oklahoma":"OK","Oregon":"OR","Pennsylvania":"PA","Rhode Island":"RI","South Carolina":"SC","South Dakota":"SD","Tennessee":"TN","Texas":"TX","Utah":"UT","Vermont":"VT","Virginia":"VA","Washington":"WA","West Virginia":"WV","Wisconsin":"WI","Wyoming":"WY","Puerto Rico":"PR" };
async function placeSuggestions(q) {
  q = String(q || "").replace(/\s+/g, " ").trim().slice(0, 60);
  if (q.length < 2) return [];
  const key = q.toLowerCase(), hit = placeCache.get(key);
  if (hit && Date.now() - hit.at < 864e5) return hit.list;
  const ctl = new AbortController(), timer = setTimeout(() => ctl.abort(), 2500);
  try {
    const r = await fetch(`https://photon.komoot.io/api/?q=${encodeURIComponent(q)}&limit=12&lang=en`, { headers: { "User-Agent": UA }, signal: ctl.signal });
    const j = await r.json();
    const seen = new Set(), list = [];
    for (const f of (j.features || [])) {
      const p = f.properties || {}; if (!p.name) continue;
      if (!/^(country|state|city|town|village|district|county|locality|island|beach|bay|peninsula|cape|region|archipelago|national_park|hamlet|suburb|neighbourhood)$/.test(String(p.type || p.osm_value || ""))
          && !["place", "natural", "boundary", "leisure", "tourism"].includes(p.osm_key)) continue;
      let label;
      if (p.type === "country") label = p.name;
      else if (p.countrycode === "US") label = [p.name, US[p.state] || p.state].filter(Boolean).filter((v, i, a) => a.indexOf(v) === i).join(", ");
      else label = [p.name, p.state && p.state !== p.name && p.type !== "state" ? p.state : "", p.country !== p.name ? p.country : ""].filter(Boolean).join(", ");
      const k = label.toLowerCase(); if (seen.has(k)) continue; seen.add(k); list.push(label);
      if (list.length >= 5) break;
    }
    placeCache.set(key, { at: Date.now(), list });
    if (placeCache.size > 2000) placeCache.delete(placeCache.keys().next().value);
    return list;
  } catch (e) { return []; } finally { clearTimeout(timer); }
}

/* ---------- ambassadors: live from ApparelMagic (customers with the Ambassador box checked) ----------
   AM gives name, email, Allowance and active status. This server keeps only what AM can't: each person's link code,
   site ID, PO name and past-season allowances (in /data/ambassadors.json). Existing links carry over from the old a/ files:
   anyone opening their old link is matched to their AM customer, and opening the Jetty Admin link brings everyone over at once.
   New links are only handed out after that first carry-over, so nobody already emailed gets a second link. */
const ROSTER_FILE = () => path.join(DATA_DIR, "ambassadors.json");
const ROSTER_CACHE = () => path.join(DATA_DIR, "roster-cache.json");
const PO_SEASON = (() => { const [n, y] = String(SEASON.season || "").split(" "); return ({ Spring: "SPR", Summer: "SUM", Fall: "FAL", Holiday: "HOL" }[n] || String(n || "").slice(0, 3).toUpperCase()) + String(y || "").slice(-2); })();
let RSTATE = readJson(ROSTER_FILE(), null) || { seeded: false, customers: {} };
let AMB = new Map(readJson(ROSTER_CACHE(), []).map(r => [r.cid, r]));   // cid -> AM record
for (const r of AMB.values()) cache.customers.set(r.amc, r.cid);
let CODES = new Map();                                                 // code -> cid
let rosterAt = 0, rosterErr = "";
function indexCodes() { CODES = new Map(); for (const [cid, st] of Object.entries(RSTATE.customers)) for (const c of [st.code, ...(st.alias || [])]) if (c) CODES.set(c, cid); }
indexCodes();
const saveRState = () => writeJson(ROSTER_FILE(), RSTATE);
const cleanName = s => String(s || "").replace(/\s*\(.*$/, "").replace(/\s+-\s*\d+\s*$/, "").replace(/\s+/g, " ").trim();
const titleIf = s => String(s || "").split(" ").map(w => w.length > 2 && (w === w.toLowerCase() || w === w.toUpperCase()) ? w.charAt(0).toUpperCase() + w.slice(1).toLowerCase() : w).join(" ");   // "darren muschett", "Arthur GORDON" -> proper case
const money0 = v => { const n = parseFloat(String(v ?? "").replace(/[^0-9.]/g, "")); return isFinite(n) ? n : null; };
function newCode() { const A = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"; let c; do { c = Array.from(crypto.randomBytes(14), b => A[b % A.length]).join(""); } while (CODES.has(c)); return c; }
function newId() { let id; const used = new Set(Object.values(RSTATE.customers).map(x => x.id)); do { id = crypto.randomBytes(4).toString("hex"); } while (used.has(id)); return id; }
function amName(r) { const f = String(r.first_name || "").trim(), l = String(r.last_name || "").trim(); return titleIf(f && l ? `${f} ${l}` : cleanName(r.customer_name)); }
function amOwner(r) { return String(r.last_name || "").trim() || titleIf(cleanName(r.customer_name).split(" ").slice(-1)[0]) || "Ambassador"; }
async function refreshRoster() {
  if (!AM_TOKEN) return;
  try {
    const rows = await amGetAll("customers/", [{ field: "ambassador", operator: "=", value: "1" }]);   // all pages, in case AM returns more than one
    const next = new Map();
    for (const r of rows) {
      if (String(r.ambassador) !== "1" || String(r.is_active ?? "1") !== "1") continue;
      const cid = String(r.customer_id);
      const kept = !!(RSTATE.customers[cid] || {}).name;
      next.set(cid, { cid, amc: String(r.customer_name || "").trim(), n: amName(r), e: String(r.email || "").trim(), a: money0(r.allowance), owner: amOwner(r),
        missing: [!money0(r.allowance) && "Allowance", !String(r.email || "").trim() && "Email", !kept && !(r.first_name && r.last_name) && "First/Last name"].filter(Boolean) });
      cache.customers.set(String(r.customer_name || "").trim(), cid);
    }
    let changed = false;
    for (const [cid, r] of next) {
      let st = RSTATE.customers[cid];
      if (!st && RSTATE.seeded) { st = RSTATE.customers[cid] = { id: newId(), code: newCode(), owner: r.owner, pa: {}, added: new Date().toISOString() }; changed = true;
        console.log(JSON.stringify({ event: "ambassador_added", name: r.n, customer: r.amc })); }
      if (st && r.a != null && (st.pa || (st.pa = {}))[PO_SEASON] !== r.a) { st.pa[PO_SEASON] = r.a; changed = true; }   // remembers each season's allowance
    }
    AMB = next; rosterAt = Date.now(); rosterErr = "";
    if (changed) { saveRState(); indexCodes(); }
    writeJson(ROSTER_CACHE(), [...next.values()]);
  } catch (e) { rosterErr = e.message; console.error(JSON.stringify({ event: "roster_refresh_failed", error: e.message })); }
}
function ambRecord(cid) {   // what the rest of the site calls "me"
  const r = AMB.get(cid), st = RSTATE.customers[cid];
  if (!r || !st) return null;
  const n = st.name || r.n;   // people from the original sheet keep that name; new ambassadors use their AM name
  return { n, f: n.split(" ")[0], a: r.a ?? 0, e: r.e, id: st.id, cid, amc: r.amc, po: `${st.owner || r.owner} AMB, ${PO_SEASON}`, pa: { ...(st.pa || {}) }, code: st.code, missing: r.missing };
}
function liveRoster() { return [...AMB.keys()].map(ambRecord).filter(Boolean).sort((a, b) => a.n.toLowerCase().localeCompare(b.n.toLowerCase())); }
function adoptLegacy(p, code) {   // match an old-link payload to its AM customer and keep its code, ID, PO name and past allowances
  const cid = p.amc && cache.customers.get(String(p.amc).trim());
  if (!cid || !AMB.has(cid)) return null;
  const st = RSTATE.customers[cid];
  if (!st) RSTATE.customers[cid] = { id: p.id, code, owner: poOwnerRaw(p.po), pa: { ...(p.pa || {}) }, name: p.n, added: "carried over" };
  else if (!st.name && p.n && st.added === "carried over") st.name = p.n;
  if (st && st.code !== code && !(st.alias || []).includes(code)) (st.alias = st.alias || []).push(code);   // both links keep working
  return cid;
}
const poOwnerRaw = po => String(po || "").split(/\s+AMB\b/i)[0].trim();
function unlock(code) {
  code = String(code || "").toUpperCase();
  if (!/^[A-Z0-9]{8,32}$/.test(code)) throw new Error("bad_code");
  if (RSTATE.store && code === RSTATE.store.code) return storeMe();
  const cid = CODES.get(code);
  if (cid) { const me = ambRecord(cid); if (!me) throw new Error("bad_code"); return me; }   // unchecked in AM = link off
  const p = legacyUnlock(code);
  if (p.admin || p.t) {                            // Jetty Admin / test accounts stay as they are
    if (p.admin && Array.isArray(p.roster) && rosterAt && AMB.size) {   // admin visit (once AM has answered): bring every existing link over
      const before = JSON.stringify(RSTATE);
      let n = 0; for (const x of p.roster) if (adoptLegacy(x, x.code)) n++;
      if (!RSTATE.seeded) { RSTATE.seeded = true; console.log(JSON.stringify({ event: "roster_seeded", carried: n })); setTimeout(refreshRoster, 10); }
      if (JSON.stringify(RSTATE) !== before) { saveRState(); indexCodes(); }
    }
    return { ...p, ...(p.admin ? { roster: liveRoster() } : {}) };
  }
  const got = adoptLegacy(p, code);
  if (!got) throw new Error("bad_code");
  saveRState(); indexCodes();   // next time this code is found directly
  return ambRecord(got);
}
setTimeout(() => productIndex().catch(() => {}), 5000);
const rosterReady = refreshRoster(); setInterval(refreshRoster, 2 * 60 * 1000);

/* ---------- contact info + shipping instructions (read from / written to the AM customer; nothing stored here) ---------- */
const CONTACT_FIELDS = { address_1: 100, address_2: 100, city: 60, state: 30, postal_code: 12, country: 40, phone: 30, email: 120, shipping_info: 1000 };
async function amCustomer(amc) {
  const id = await customerId(amc);
  const rows = await amGet("customers/", [{ field: "customer_id", operator: "=", value: id }]);
  const c = rows.find(r => String(r.customer_id) === id);
  if (!c) throw new Error("AM customer not found");
  return { id, c };
}
function contactOut(c) { return Object.fromEntries(Object.keys(CONTACT_FIELDS).map(k => [k, String(c[k] ?? "")])); }
function cleanContact(input) {
  const out = {};
  for (const [k, max] of Object.entries(CONTACT_FIELDS)) if (k in (input || {})) out[k] = String(input[k] ?? "").replace(k === "shipping_info" ? /\r/g : /\s+/g, k === "shipping_info" ? "" : " ").trim().slice(0, max);
  if ("email" in out && out.email && !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(out.email)) throw Object.assign(new Error("That email address doesn't look right."), { status: 400 });
  if ("state" in out && /^[a-z]{2}$/i.test(out.state)) out.state = out.state.toUpperCase();
  return out;
}
async function updateContact(me, changes) {
  const { id, c } = await amCustomer(me.amc);
  const diff = Object.fromEntries(Object.entries(changes).filter(([k, v]) => String(c[k] ?? "") !== v));
  if (Object.keys(diff).length) {
    await amPut(`customers/${id}`, { customer_id: id, ...diff });
    console.log(JSON.stringify({ event: "contact_updated", ambassador: me.n, fields: Object.keys(diff) }));
    if (diff.email && AMB.has(id)) AMB.get(id).e = diff.email;   // AM is the source; this just avoids waiting for the next refresh
  }
  return { ...contactOut(c), ...diff };
}

/* ---------- Flagship exchanges ----------
   Flagship staff open their own link (no store, just the ambassador list), pick the ambassador and the invoice they're
   exchanging from, the items coming back and the items going out, and the warehouses. It waits for Jetty Admin to
   approve; approving creates the credit memo against that invoice (returned items, into "returned to") and adds the
   taken items to the same invoice (pulled from "taken from"). Every AM change is read back and checked. */
const EX_FILE = () => path.join(DATA_DIR, "exchanges.json");
const readEx = () => readJson(EX_FILE(), []);
const writeEx = list => writeJson(EX_FILE(), list);
const EX_WAREHOUSES = ["DTC - Flagship 176", "Distribution Center", "DTC - Long Branch", "DTC - Box Truck Mobile Store"];
let whCache = null;
async function warehouseList() {
  if (whCache) return whCache;
  const rows = await amGet("warehouses/");
  return (whCache = EX_WAREHOUSES.map(n => { const w = rows.find(r => String(r.name || r.warehouse_name || "").trim().toLowerCase() === n.toLowerCase()); return w ? { id: String(w.warehouse_id || w.id), name: n } : null; }).filter(Boolean));
}
function storeMe() { return { n: "Flagship Store", f: "Flagship", store: 1, id: "store", roster: liveRoster().map(r => ({ id: r.id, n: r.n, amc: r.amc })) }; }
async function ambInvoices(amb) {   // invoices for this ambassador's AM customer + PO name, with what's still returnable per line
  const cid = await customerId(amb.amc);
  const rows = await amGet("invoices/", [{ field: "customer_id", operator: "=", value: cid }], { pagination: { page_size: 1000 } });
  // Invoices often don't carry the PO, so take it from the order each invoice was made from.
  const orderPo = new Map((await allOrders(cid)).map(o => [String(o.order_id), o.customer_po || ""]));
  for (const i of rows) if (!seasonOfPo(i.customer_po) && i.order_id) i.customer_po = orderPo.get(String(i.order_id)) || i.customer_po;
  const mine = rows.filter(i => String(i.void || "0") !== "1" && seasonOfPo(i.customer_po) && !seasonOfPo(i.customer_po).test && poOwner(i.customer_po) === poOwner(amb.po));
  const out = [];
  for (const inv of mine.sort((a, b) => Number(b.invoice_id) - Number(a.invoice_id)).slice(0, 12)) {
    let credited = {};
    try {
      const cms = await amGet("credit_memos/", [{ field: "invoice_id", operator: "=", value: String(inv.invoice_id) }]);
      for (const cm of cms) if (String(cm.void || "0") !== "1") for (const it of cm.credit_memo_items || []) credited[it.invoice_item_id] = (credited[it.invoice_item_id] || 0) + Number(it.qty || 0);
    } catch (e) {}
    const s = seasonOfPo(inv.customer_po);
    out.push({ invoiceId: String(inv.invoice_id), orderId: String(inv.order_id || ""), date: inv.date || "", po: inv.customer_po, season: s.label,
      lines: (inv.invoice_items || []).map(it => ({ itemId: String(it.id), skuId: String(it.sku_id), style: it.style_number || "", desc: it.description || "", color: it.attr_2 || "",
        size: it.size || "", qty: Number(it.qty || 0), left: Math.max(0, Number(it.qty || 0) - (credited[String(it.id)] || 0)), price: Number(it.unit_price || 0), wh: String(it.warehouse_id || "") }))
        .filter(l => l.qty > 0) });
  }
  try { const im = await productImages(out.flatMap(i => i.lines.map(l => l.style))); out.forEach(i => i.lines.forEach(l => { l.img = im[l.style] || ""; })); } catch (e) {}
  return out;
}
async function skuLookup(q) {   // UPC (scanned or typed) or exact style number -> sizes with retail price and store stock
  q = String(q || "").trim().toUpperCase(); if (!q) return [];
  const field = /^\d{11,14}$/.test(q) ? "upc_display" : "style_number";
  const rows = await amGet("inventory/", [{ field, operator: "=", value: q }], { pagination: { page_size: 200 } });
  const list = rows.filter(r => String(r.active ?? "1") === "1").map(r => ({ skuId: String(r.sku_id), upc: r.upc_display || "", style: r.style_number || "", desc: r.description || "",
    color: r.attr_2 || "", colorName: r.attr_2_name || "", size: r.size || "", price: Number(r.retail_price || 0), pos: Number(r.size_position || 0),
    stock: { "DTC - Flagship 176": r.flagship_qty, "DTC - Long Branch": r.long_branch_qty } })).sort((a, b) => a.style.localeCompare(b.style) || a.pos - b.pos);
  try { const im = await productImages(list.map(x => x.style)); list.forEach(x => { x.img = im[x.style] || ""; }); } catch (e) {}
  return list;
}
/* Product name search for exchanges: every active AM style, refreshed twice a day (AM can only match exact values, so we search here). */
let PIDX = { at: 0, list: readJson(path.join(DATA_DIR, "product-index.json"), []), job: null };
async function amGetAll(endpoint, params = []) {
  const out = []; let last = null;
  for (let page = 0; page < 40; page++) {
    const pag = { page_size: 1000 }; if (last) pag.last_id = String(last);
    const r = await fetch(AM_BASE + endpoint + "?" + qs({ ...auth(), ...(params.length ? { parameters: params } : {}), pagination: pag }), { headers: { "User-Agent": UA, Accept: "application/json" } });
    const j = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(`AM GET ${endpoint} failed (${r.status})`);
    out.push(...(j.response || [])); last = j.meta?.pagination?.last_id; if (!last || !(j.response || []).length) break;
  }
  return out;
}
async function productIndex() {
  if (PIDX.list.length && Date.now() - PIDX.at < 12 * 36e5) return PIDX.list;
  if (!PIDX.job) PIDX.job = (async () => {
    try {
      const rows = await amGetAll("products/");
      PIDX.list = rows.filter(r => String(r.skus_active ?? "1") === "1" && String(r.is_product ?? "1") === "1" && r.style_number)
        .map(r => ({ s: String(r.style_number).trim(), d: String(r.description || "").trim(), c: String(r.web_title || "").split(" - ").slice(1).join(" - ").trim(),
          season: String(r.season || ""), id: Number(r.product_id) || 0, img: findImageUrl(r.images) || "" }))
        .sort((a, b) => b.id - a.id);
      PIDX.at = Date.now(); writeJson(path.join(DATA_DIR, "product-index.json"), PIDX.list);
    } catch (e) { console.error(JSON.stringify({ event: "product_index_failed", error: e.message })); if (PIDX.list.length) PIDX.at = Date.now() - 11 * 36e5; }
    finally { PIDX.job = null; }
  })();
  if (!PIDX.list.length) await PIDX.job;
  return PIDX.list;
}
async function productSuggest(q) {
  const words = String(q || "").toLowerCase().split(/\s+/).filter(Boolean); if (!words.length) return [];
  const list = await productIndex();
  const hits = [];
  for (const p of list) {
    const hay = (p.d + " " + p.c + " " + p.s).toLowerCase();
    if (!words.every(w => hay.includes(w))) continue;
    const score = (p.d.toLowerCase().startsWith(words[0]) ? 0 : 1) + (p.s.toLowerCase().startsWith(words[0]) ? -1 : 0);
    hits.push({ ...p, score }); if (hits.length > 400) break;
  }
  return hits.sort((a, b) => a.score - b.score || b.id - a.id).slice(0, 12).map(({ score, id, ...p }) => p);
}
function exSlackBlocks(x, title) {
  const val = list => list.reduce((n, l) => n + l.qty * (l.price || 0), 0), units = list => list.reduce((n, l) => n + l.qty, 0);
  const diffTxt = d => d > 0.005 ? `$${d.toFixed(2)} more taken` : d < -0.005 ? `$${(-d).toFixed(2)} less taken` : "Even";
  const it = l => `${l.qty} × ${l.desc || l.style} ${l.color} ${l.size} ($${(l.qty * (l.price || 0)).toFixed(2)})`.replace(/\s+/g, " ");
  return [{ type: "header", text: { type: "plain_text", text: title } },
    fieldsBlock([["Ambassador", x.amb.n], ["Invoice", x.invoiceId], ["Total returned", `$${val(x.returned).toFixed(2)} (${units(x.returned)} item${units(x.returned) === 1 ? "" : "s"})`],
      ["Total taken", `$${val(x.taken).toFixed(2)} (${units(x.taken)} item${units(x.taken) === 1 ? "" : "s"})`], ["Difference", diffTxt(val(x.taken) - val(x.returned))],
      ["Returned to", x.returnedToName], ["Taken from", x.takenFromName], ["Submitted by", x.by], ["Exchange", x.id]]),
    { type: "section", text: { type: "mrkdwn", text: `*Returned: $${val(x.returned).toFixed(2)}*\n${slackEsc(x.returned.map(it).join("\n") || "none")}\n*Taken: $${val(x.taken).toFixed(2)}*\n${slackEsc(x.taken.map(it).join("\n") || "none")}${x.notes ? `\n*Notes*\n${slackEsc(x.notes)}` : ""}` } },
    { type: "actions", elements: [{ type: "button", text: { type: "plain_text", text: "Review in Jetty Ambassador" }, url: `${SITE()}/#${x.id}` }] }];
}
async function getInvoice(id) { const r = await amGet("invoices/", [{ field: "invoice_id", operator: "=", value: String(id) }]); const inv = r.find(x => String(x.invoice_id) === String(id)); if (!inv) throw new Error("Invoice not found in AM"); return inv; }
async function applyExchange(x) {
  const log = [], inv = await getInvoice(x.invoiceId), items = inv.invoice_items || [];
  // 1) credit memo for the returned items, against this invoice, into "returned to"
  if (x.returned.length && !x.am.creditMemoId) {
    const header = { customer_id: String(inv.customer_id), invoice_id: String(inv.invoice_id), warehouse_id: x.returnedTo, division_id: String(inv.division_id || ""),
      customer_po: inv.customer_po || x.po || "", pct_discount: String(inv.pct_discount || "0"), terms_id: String(inv.terms_id || ""),
      date: new Date().toLocaleDateString("en-US", { timeZone: "America/New_York", month: "2-digit", day: "2-digit", year: "numeric" }),
      notes: `Ambassador exchange ${x.id} at Flagship (${x.by}). Returned to ${x.returnedToName}.` };
    const cmItems = x.returned.map(l => { const src = items.find(i => String(i.id) === l.itemId);
      if (!src) throw new Error(`Returned line ${l.style} ${l.size} isn't on invoice ${inv.invoice_id} anymore`);
      return { invoice_id: String(inv.invoice_id), invoice_item_id: l.itemId, sku_id: String(src.sku_id), qty: String(l.qty), unit_price: String(src.unit_price), warehouse_id: x.returnedTo }; });
    const res = await amPost("credit_memos/", { header, items: cmItems });
    const cm = Array.isArray(res) ? res[0] : res;
    x.am.creditMemoId = String(cm?.credit_memo_id || "");
    if (!x.am.creditMemoId) throw new Error("AM didn't return a credit memo number");
    const back = (await amGet("credit_memos/", [{ field: "credit_memo_id", operator: "=", value: x.am.creditMemoId }]))[0] || {};
    const got = (back.credit_memo_items || []).reduce((n, i) => n + Number(i.qty || 0), 0), want = x.returned.reduce((n, l) => n + l.qty, 0);
    const wrongWh = (back.credit_memo_items || []).some(i => String(i.warehouse_id) !== x.returnedTo);
    log.push(`Credit memo ${x.am.creditMemoId}: ${got} of ${want} units${wrongWh ? " (check warehouse)" : ""}`);
    if (got !== want || wrongWh) x.am.warn = (x.am.warn || []).concat(`Credit memo ${x.am.creditMemoId} has ${got} units${wrongWh ? " and a different warehouse" : ""}; expected ${want} into ${x.returnedToName}.`);
  }
  // 2) add the taken items to the same invoice, pulled from "taken from"
  if (x.taken.length && !x.am.invoiceUpdated) {
    const before = items.map(i => ({ id: String(i.id), qty: String(i.qty) }));
    const keep = items.map(i => ({ id: String(i.id), sku_id: String(i.sku_id), qty: String(i.qty), unit_price: String(i.unit_price), warehouse_id: String(i.warehouse_id), ...(i.order_item_id ? { order_item_id: String(i.order_item_id) } : {}) }));
    const add = x.taken.map(t => ({ sku_id: t.skuId, qty: String(t.qty), unit_price: String(t.price), warehouse_id: x.takenFrom }));
    const ok = async () => { const now = (await getInvoice(x.invoiceId)).invoice_items || [];
      const intact = before.every(b => now.some(n => String(n.id) === b.id && Number(n.qty) === Number(b.qty)));
      const added = x.taken.every(t => now.filter(n => !before.some(b => b.id === String(n.id)) && String(n.sku_id) === t.skuId && String(n.warehouse_id) === x.takenFrom).reduce((q, n) => q + Number(n.qty), 0) >= t.qty);
      return { intact, added, count: now.length }; };
    let check = null;
    for (const body of [{ invoice_items: keep.concat(add) }, { items: keep.concat(add) }]) {   // AM accepts one of these shapes; the result is verified either way
      try { await amPut(`invoices/${x.invoiceId}`, { invoice_id: x.invoiceId, ...body }); } catch (e) { log.push("Invoice update attempt: " + e.message.slice(0, 160)); }
      check = await ok();
      if (check.added || !check.intact) break;
    }
    if (!check.intact) throw new Error(`Invoice ${x.invoiceId} changed unexpectedly while adding items. Check it in AM.`);
    if (!check.added) throw new Error(`AM didn't add the taken items to invoice ${x.invoiceId}. Nothing on the invoice was changed.`);
    x.am.invoiceUpdated = true; log.push(`Invoice ${x.invoiceId}: added ${x.taken.reduce((n, t) => n + t.qty, 0)} units from ${x.takenFromName}`);
  }
  return log;
}

/* ---------- Extra gear (samples, gifts): recorded here only, never sent to AM, never counted against allowances ---------- */
const GEAR_FILE = () => path.join(DATA_DIR, "extra-gear.json");
const readGear = () => readJson(GEAR_FILE(), []);
const GEAR_TYPES = ["Sample", "Gift", "Event", "Other"];
function cleanGearItem(it) {
  const qty = parseInt(it.qty, 10);
  const out = { style: clip(it.style, 40), desc: clip(it.desc, 120), color: clip(it.color, 40), size: clip(it.size, 20), qty: qty > 0 && qty < 100 ? qty : 1, img: /^https?:\/\/\S+$|^img\/[\w.-]+$/.test(String(it.img || "")) ? String(it.img).slice(0, 400) : "" };
  return out.style || out.desc ? out : null;
}

/* ---------- Cut products: hidden from the store, deleted from open ambassador orders in AM, ambassador emailed ----------
   The list holds style numbers: a full one (07276PAC-M1001CLD) cuts that colour, a base (07276PAC-M1001) cuts every colour. */
const CUT_FILE = () => path.join(DATA_DIR, "cut-products.json"), CUT_RUNS = () => path.join(DATA_DIR, "cut-runs.json");
const readCut = () => readJson(CUT_FILE(), { styles: [], updated: "", by: "" });
const isCut = (style, list = readCut().styles) => { const st = String(style || "").toUpperCase().trim(); return !!st && list.some(c => st === c || st.startsWith(c)); };
const money2 = n => "$" + Number(n || 0).toFixed(2);
const STYLE_COLOR = (() => { const m = {}; for (const v of Object.values(CATALOG)) if (v.s && v.c) m[v.s] = v.c; return m; })();   // style -> "Cloud" etc.
async function cutScan(self) {   // every open, not-yet-shipped ambassador order line that's on the cut list (+ the admin's own TEST orders, for testing)
  const list = readCut().styles; if (!list.length) return [];
  const openTasks = new Set(readJson(CUT_TASKS(), []).filter(t => t.status === "open").map(t => t.orderId));
  const out = [], people = liveRoster().concat(self && self.amc ? [{ ...self, testOk: true }] : []);
  for (const amb of people) {
    let rows = [];
    try { rows = await allOrders(await customerId(amb.amc)); } catch (e) { out.push({ amb: { id: amb.id, n: amb.n }, error: e.message.slice(0, 160) }); continue; }
    for (const o of rows) {
      const s = seasonOfPo(o.customer_po);
      if (!s || (s.test && !amb.testOk) || poOwner(o.customer_po) !== poOwner(amb.po) || String(o.credit_status || "").toLowerCase() === "cancelled" || String(o.is_open ?? "1") === "0") continue;
      const lines = (o.order_items || []).filter(it => isCut(it.style_number, list) && Number(it.qty || 0) - Number(it.qty_cxl || 0) > 0);
      if (!lines.length) continue;
      const map = it => ({ itemId: String(it.id), style: it.style_number || "", desc: it.description || "", color: STYLE_COLOR[it.style_number] || it.attr_2 || "", size: it.size || "", qty: Number(it.qty || 0) - Number(it.qty_cxl || 0), price: Number(it.unit_price || 0) });
      const started = it => Number(it.qty_picked || 0) > 0 || Number(it.qty_shipped || 0) > 0;
      out.push({ amb: { id: amb.id, n: amb.n }, orderId: String(o.order_id), po: o.customer_po, onList: openTasks.has(String(o.order_id)), season: s.label, date: o.date || "", creditStatus: o.credit_status || "",
        remove: lines.filter(it => !started(it)).map(map), blocked: lines.filter(started).map(map), allLines: (o.order_items || []).length });
    }
  }
  return out;
}
async function getOrder(id) { const r = await amGet("orders/", [{ field: "order_id", operator: "=", value: String(id) }]); const o = r.find(x => String(x.order_id) === String(id)); if (!o) throw new Error("Order not found in AM"); return o; }
async function poSpend(amb, po) {   // spend + allowance for the season of a given PO (orders can be from an earlier or later season)
  const me2 = { ...amb, po }, s = seasonOfPo(po);
  spentCache.delete(ambKey(me2));
  const spent = (await seasonSpend(me2, true)).spent;
  const allowance = po === amb.po ? Number(amb.a) : Number((amb.pa || {})[s && s.code] ?? amb.a);
  return { spent, allowance };
}
const CUT_TASKS = () => path.join(DATA_DIR, "cut-tasks.json");
const cutLine = it => ({ itemId: String(it.id), style: it.style_number || "", desc: it.description || "", color: STYLE_COLOR[it.style_number] || it.attr_2 || "", size: it.size || "", qty: Number(it.qty || 0) - Number(it.qty_cxl || 0), price: Number(it.unit_price || 0) });
const lineLeft = (now, id) => { const n = now.find(x => String(x.id) === String(id)); return n ? Number(n.qty || 0) - Number(n.qty_cxl || 0) : 0; };
async function cutApplyOne(amb, orderId) {   // remove the cut lines from one order if AM allows it; otherwise hand them to staff to delete in AM
  const o = await getOrder(orderId), items = o.order_items || [], list = readCut().styles;
  const cut = items.filter(it => isCut(it.style_number, list) && !(Number(it.qty_picked || 0) > 0 || Number(it.qty_shipped || 0) > 0) && Number(it.qty || 0) - Number(it.qty_cxl || 0) > 0);
  const base = { orderId: String(orderId), po: o.customer_po, wasPending: String(o.credit_status || "") === "Pending" };
  if (!cut.length) return { ...base, status: "none", removed: [] };
  const keep = items.filter(it => !cut.includes(it)), removed = cut.map(cutLine);
  if (!keep.length) {   // every line is cut: cancel the whole order (a status change, which AM allows)
    await amPut(`orders/${orderId}`, { order_id: String(orderId), credit_status: "Cancelled" });
    if (String((await getOrder(orderId)).credit_status || "").toLowerCase() !== "cancelled") throw new Error("AM didn't cancel the order");
    return { ...base, status: "done", removed, how: "cancelled (every item was cut)", wasPending: false };
  }
  // try a line-level edit in case this AM account allows it; read back either way
  for (const it of cut) { try { await amPut(`order_items/${it.id}`, { id: String(it.id), qty_cxl: String(it.qty) }); } catch (e) { break; } }
  const now = (await getOrder(orderId)).order_items || [];
  if (!keep.every(k => lineLeft(now, k.id) === Number(k.qty || 0) - Number(k.qty_cxl || 0))) throw new Error(`Order ${orderId} changed unexpectedly. Check it in AM.`);
  if (cut.every(c => lineLeft(now, c.id) <= 0)) return { ...base, status: "done", removed, how: `${removed.reduce((n, r) => n + r.qty, 0)} unit(s) removed` };
  return { ...base, status: "manual", removed };
}
async function approveIfUnder(amb, orderId, po) {   // a Pending order that's now within the season allowance → Approved
  try {
    const o = await getOrder(orderId); if (String(o.credit_status || "") !== "Pending") return false;
    const sp = await poSpend(amb, po); if (sp.spent > sp.allowance + 0.005) return false;
    await amPut(`orders/${orderId}`, { order_id: String(orderId), credit_status: "Approved" });
    return String((await getOrder(orderId)).credit_status) === "Approved";
  } catch (e) { return false; }
}
async function tellAmbassador(amb, removed, po) {   // store banner + the automatic email; returns {emailed} or {emailError}
  const freed = removed.reduce((n, r) => n + r.qty * r.price, 0);
  let left = Number(amb.a); try { const sp = await poSpend(amb, po || amb.po); left = sp.allowance - sp.spent; } catch (e) {}
  const notes = readJson(path.join(DATA_DIR, "cut-notices.json"), {}), prev = notes[amb.id] && !notes[amb.id].seen ? notes[amb.id].removed : [];
  notes[amb.id] = { at: new Date().toISOString(), removed: prev.concat(removed), freed: (notes[amb.id] && !notes[amb.id].seen ? notes[amb.id].freed : 0) + freed, seen: false };
  writeJson(path.join(DATA_DIR, "cut-notices.json"), notes);
  const tpl = readTemplates().templates.find(t => t.id === "cut-notice"), to = ambEmails(amb);
  if (!tpl) return { emailError: "template missing" };
  if (!to.length) return { emailError: "no email on file" };
  if (!mailReady()) return { emailError: "Jon's Gmail isn't connected" };
  const m = renderTemplate(tpl, amb, { removed_items: removed.map(r => `- ${r.desc || r.style}${r.color ? ", " + r.color : ""}, Size ${r.size}${r.qty > 1 ? " × " + r.qty : ""} (${money2(r.qty * r.price)})`).join("\n"),
    freed: money2(freed), allowance_left: money2(Math.max(0, left)) });
  try { await sendMail({ to, subject: m.subject, text: m.text, html: m.html }); return { emailed: true }; } catch (e) { return { emailError: e.message.slice(0, 160) }; }
}
function ambFor(id, self) { return liveRoster().find(r => r.id === id) || (self && self.id === id ? { ...self } : null); }
/* Slack for cut runs. With a bot token (Railway: SLACK_BOT_TOKEN + SLACK_CHANNEL_ID, the same Jetty Distro Bot) the site posts
   one message and edits it in place as orders are marked done. Without one it posts through the webhook and never sends a
   separate "finished" message: the original alert just stays as it was, and the Cut Products tab shows the result. */
const SLACK_BOT = process.env.SLACK_BOT_TOKEN || "", SLACK_CH = process.env.SLACK_CHANNEL_ID || "";
async function slackBot(method, body) {
  const r = await fetch((process.env.SLACK_API_BASE || "https://slack.com/api/") + method, { method: "POST", headers: { Authorization: "Bearer " + SLACK_BOT, "Content-Type": "application/json; charset=utf-8" }, body: JSON.stringify(body) });
  const j = await r.json().catch(() => ({})); if (!j.ok) throw new Error(`Slack ${method}: ${j.error || r.status}`); return j;
}
function cutMessage(results) {
  const ok = results.filter(r => r.status === "done"), man = results.filter(r => r.status === "manual"), bad = results.filter(r => r.status === "error");
  const freed = ok.reduce((n, r) => n + r.removed.reduce((m, x) => m + x.qty * x.price, 0), 0);
  const item = x => `• ${x.desc || x.style}${x.color ? ", " + x.color : ""}, Size ${x.size}${x.qty > 1 ? " × " + x.qty : ""} (${x.style})`;
  const orderBlock = (r, note, mark = "") => ({ type: "section", text: { type: "mrkdwn", text: `${mark}*${slackEsc(r.amb)} · Order ${slackEsc(r.orderId)}*${note ? "  _" + note + "_" : ""}\n` + slackEsc(r.removed.map(item).join("\n")) } });
  const blocks = [{ type: "header", text: { type: "plain_text", text: man.length ? "Cut products: delete in AM" : "Cut products: all done" } },
    ...man.map(r => orderBlock(r, "delete these lines in AM, then Mark done")),
    ...ok.map(r => orderBlock(r, `${r.how}${r.approved ? " · re-approved" : ""}${r.emailed ? " · ambassador emailed" : r.emailError ? " · not emailed: " + r.emailError : ""}`, ":white_check_mark: ")),
    ...bad.map(r => ({ type: "section", text: { type: "mrkdwn", text: `*${slackEsc(r.amb)} · Order ${slackEsc(r.orderId)}*  _needs a look_\n${slackEsc(r.error)}` } })),
    ctx(`${ok.length} done · ${man.length} to delete in AM${bad.length ? ` · ${bad.length} need a look` : ""} · ${money2(freed)} allowance freed`)].slice(0, 49);
  const first = man[0] || ok[0] || bad[0];
  return { text: `Cut products: ${first.amb} · Order ${first.orderId}${results.length > 1 ? ` (+${results.length - 1} more)` : ""}`, blocks, color: bad.length ? "#D93025" : man.length ? "#E0A100" : "#2D7A4B" };
}
async function cutSlackPost(results) {   // returns {channel, ts} when posted as the bot (so it can be edited later)
  if (!results.length) return null;
  const m = cutMessage(results);
  if (SLACK_BOT && SLACK_CH) {
    const tag = (SLACK_MENTIONS.cutrun || []).map(id => `<@${id}>`).join(" ");
    try { const j = await slackBot("chat.postMessage", { channel: SLACK_CH, text: (tag ? tag + " " : "") + m.text, ...(tag ? { blocks: [{ type: "section", text: { type: "mrkdwn", text: tag } }] } : {}), attachments: [{ color: m.color, blocks: m.blocks }] });
      return { channel: j.channel, ts: j.ts, tag }; } catch (e) { console.error(JSON.stringify({ event: "slack_bot_failed", error: e.message })); }
  }
  notify("cutrun", m.text, m.blocks, false, m.color);
  return null;
}
async function cutSlackEdit(run) {   // re-draw the original alert with the latest status of each order (bot token only)
  if (!run || !run.slack || !SLACK_BOT) return;
  const m = cutMessage(run.results);
  try { await slackBot("chat.update", { channel: run.slack.channel, ts: run.slack.ts, text: (run.slack.tag ? run.slack.tag + " " : "") + m.text,
    ...(run.slack.tag ? { blocks: [{ type: "section", text: { type: "mrkdwn", text: run.slack.tag } }] } : {}), attachments: [{ color: m.color, blocks: m.blocks }] }); }
  catch (e) { console.error(JSON.stringify({ event: "slack_update_failed", error: e.message })); }
}
async function cutApply(orderIds, byName, self) {
  const scan = await cutScan(self), want = new Set((orderIds || []).map(String)), results = [];
  const tasks = readJson(CUT_TASKS(), []);
  const byAmb = new Map();
  for (const row of scan) if (row.orderId && want.has(row.orderId) && row.remove.length) { if (!byAmb.has(row.amb.id)) byAmb.set(row.amb.id, []); byAmb.get(row.amb.id).push(row); }
  for (const [ambId, rows] of byAmb) {
    const amb = ambFor(ambId, self); if (!amb) continue;
    const done = [];
    for (const row of rows) {
      let r; try { r = await cutApplyOne(amb, row.orderId); } catch (e) { results.push({ status: "error", amb: amb.n, ambId, orderId: row.orderId, error: e.message.slice(0, 200), removed: [] }); continue; }
      if (r.status === "manual") {   // AM refused: staff deletes these lines in AM, then marks the order done
        const open = tasks.find(t => t.orderId === r.orderId && t.status === "open");
        if (open) open.lines = r.removed; else tasks.unshift({ id: "CT-" + Date.now().toString(36).toUpperCase() + Math.random().toString(36).slice(2, 5), ambId, amb: amb.n, orderId: r.orderId, po: r.po, season: (seasonOfPo(r.po) || {}).label || "", lines: r.removed, status: "open", created: new Date().toISOString(), by: byName });
        results.push({ status: "manual", amb: amb.n, ambId, orderId: r.orderId, removed: r.removed });
      } else if (r.status === "done") { r.approved = r.wasPending ? await approveIfUnder(amb, r.orderId, r.po) : false; done.push(r); results.push({ status: "done", amb: amb.n, ambId, orderId: r.orderId, how: r.how, approved: r.approved, removed: r.removed }); }
    }
    histCache.delete(ambKey(amb)); spentCache.delete(ambKey(amb)); seasonsCache = null;
    const removed = done.flatMap(d => d.removed);
    if (removed.length) { const t = await tellAmbassador(amb, removed, done[0].po); results.filter(x => x.ambId === ambId && x.status === "done").forEach(x => Object.assign(x, t)); }
  }
  const run = { id: "CUT-" + Date.now().toString(36).toUpperCase(), at: new Date().toISOString(), by: byName, results };
  run.slack = await cutSlackPost(results);
  for (const t of tasks) if (t.status === "open" && results.some(r => r.status === "manual" && r.orderId === t.orderId)) t.runId = run.id;
  writeJson(CUT_TASKS(), tasks.slice(0, 500));
  const runs = readJson(CUT_RUNS(), []); runs.unshift(run); writeJson(CUT_RUNS(), runs.slice(0, 50));
  return run;
}
async function cutFinish(ids, byName, self) {   // staff deleted the lines in AM: check, re-approve, email, banner
  const tasks = readJson(CUT_TASKS(), []), pick = tasks.filter(t => t.status === "open" && (!ids || !ids.length || ids.includes(t.id))), results = [];
  const finishedByAmb = new Map();
  for (const t of pick) {
    const amb = ambFor(t.ambId, self);
    try {
      const o = await getOrder(t.orderId), now = o.order_items || [];
      const still = t.lines.filter(l => lineLeft(now, l.itemId) > 0);
      if (String(o.credit_status || "").toLowerCase() !== "cancelled" && still.length) { results.push({ status: "still", taskId: t.id, amb: t.amb, orderId: t.orderId, still }); continue; }
      t.status = "done"; t.doneAt = new Date().toISOString(); t.doneBy = byName;
      const approved = amb ? await approveIfUnder(amb, t.orderId, t.po) : false;
      const r = { status: "done", taskId: t.id, amb: t.amb, ambId: t.ambId, orderId: t.orderId, how: "lines deleted in AM", approved, removed: t.lines };
      results.push(r);
      if (amb) { if (!finishedByAmb.has(t.ambId)) finishedByAmb.set(t.ambId, { amb, po: t.po, rs: [] }); finishedByAmb.get(t.ambId).rs.push(r); histCache.delete(ambKey(amb)); spentCache.delete(ambKey(amb)); }
    } catch (e) { results.push({ status: "error", taskId: t.id, amb: t.amb, orderId: t.orderId, error: e.message.slice(0, 200), removed: [] }); }
  }
  seasonsCache = null;
  writeJson(CUT_TASKS(), tasks);
  for (const { amb, po, rs } of finishedByAmb.values()) { const told = await tellAmbassador(amb, rs.flatMap(r => r.removed), po); rs.forEach(r => Object.assign(r, told)); }
  const run = { id: "CUT-" + Date.now().toString(36).toUpperCase(), at: new Date().toISOString(), by: byName, results, finish: true };
  const runs = readJson(CUT_RUNS(), []);
  // no new Slack message: update the original alert(s) these orders came from
  for (const r of results.filter(x => x.status === "done")) {
    const t = tasks.find(x => x.id === r.taskId), orig = t && runs.find(x => x.id === t.runId);
    if (!orig) continue;
    const i = orig.results.findIndex(x => x.orderId === r.orderId && x.status === "manual");
    if (i >= 0) orig.results[i] = { ...orig.results[i], status: "done", how: r.how, approved: r.approved, emailed: r.emailed, emailError: r.emailError };
    orig.touched = true;
  }
  for (const orig of runs.filter(x => x.touched)) { delete orig.touched; await cutSlackEdit(orig); }
  runs.unshift(run); writeJson(CUT_RUNS(), runs.slice(0, 50));
  return run;
}

/* ---------- order ---------- */
const seen = new Map(); // orderId -> result (stops double submits)
async function handleOrder(input) {
  if (SEASON.storeOpen === false && process.env.STORE_OPEN !== "1") throw Object.assign(new Error(`Ordering opens with ${SEASON.nextSeason || "the next season"}. We'll let you know when it's ready.`), { status: 403 });
  const me = unlock(String(input.code || "").toUpperCase());
  if (!me.amc) throw Object.assign(new Error("This ambassador has no AM customer set up yet."), { status: 409 });
  const orderId = String(input.orderId || "").slice(0, 40);
  if (orderId && seen.has(orderId)) return seen.get(orderId);

  const cutNow = readCut().styles;
  const lines = (input.lines || []).map(l => ({ upc: String(l.upc), qty: parseInt(l.qty, 10) }))
    .filter(l => CATALOG[l.upc] && l.qty > 0 && l.qty <= 99 && !isCut(CATALOG[l.upc].s, cutNow));
  if (!lines.length) throw Object.assign(new Error("Cart is empty."), { status: 400 });

  const method = String(input.method || "");
  const s = input.shipTo || {};
  const shipInstr = typeof input.shipInstr === "string" ? input.shipInstr.replace(/\r/g, "").trim().slice(0, 1000) : null;
  const notes = String(input.notes || "").slice(0, 1000);
  const header = {
    customer_id: await customerId(me.amc),
    customer_po: me.po,
    warehouse_id: await warehouseId(),
    division_id: await divisionId(),
    [SOURCE_FIELD]: SOURCE_VALUE,
    pct_discount: "100",
    state: DEFAULT_STATE,
    date_start: process.env.AM_START_DATE || SEASON.startDate,
  };
  let fulfil;
  if (PICKUP[method]) {
    fulfil = `${PICKUP[method].label} (${PICKUP[method].addr})`;
  } else if (method === "delivery") {
    for (const k of ["name", "line1", "city", "zip"]) if (!String(s[k] || "").trim()) throw Object.assign(new Error("Delivery address is incomplete."), { status: 400 });
    Object.assign(header, {
      name: String(s.name).slice(0, 100), address_1: String(s.line1).slice(0, 100), address_2: String(s.line2 || "").slice(0, 100),
      city: String(s.city).slice(0, 60), state: stateCode(s.state), postal_code: String(s.zip).slice(0, 12),
      country: "USA", phone: String(s.phone || "").slice(0, 30),
    });
    fulfil = "Delivery";
  } else throw Object.assign(new Error("Choose pickup or delivery."), { status: 400 });

  if (shipInstr !== null) header.shipping_info = shipInstr;   // the order's Shipping Instructions field (pickup/delivery is in the notes)

  const retail = lines.reduce((t, l) => t + l.qty * CATALOG[l.upc].p, 0);
  let before = null;
  try { before = (await seasonSpend(me, true)).spent; } catch (e) { console.error(JSON.stringify({ event: "spend_lookup_failed", error: e.message })); }
  const total = (before || 0) + retail;
  header.notes = [`Ambassador store order ${orderId} – ${me.n}${me.t ? " (TEST)" : ""}`, fulfil,
    `This order: $${retail.toFixed(2)} retail` + (before !== null ? `. Season total: $${total.toFixed(2)} of $${Number(me.a).toFixed(2)} allowance${total > me.a ? ` (OVER by $${(total - me.a).toFixed(2)})` : ""}` : ` (allowance $${Number(me.a).toFixed(2)})`),
    notes ? `Ambassador notes: ${notes}` : ""].filter(Boolean).join("\n");

  // Over the season allowance (counting earlier orders) -> order goes in as Pending for review; otherwise Approved.
  const overAllowance = total > Number(me.a) + 0.005;
  header.credit_status = overAllowance ? "Pending" : "Approved";

  const ids = await skuIds(lines.map(l => l.upc));
  const items = lines.map(l => ({ sku_id: ids[l.upc], qty: String(l.qty), unit_price: CATALOG[l.upc].p.toFixed(2), warehouse_id: header.warehouse_id }));
  const payload = { header, items };

  console.log(JSON.stringify({ event: "order", dryRun: DRY_RUN, orderId, ambassador: me.n, customer: me.amc, po: me.po, units: lines.reduce((t, l) => t + l.qty, 0), retail, payload }));
  if (DRY_RUN) return { ok: true, dryRun: true, orderId, wouldSend: payload };

  const res = await amPost("orders/", payload);
  const created = Array.isArray(res) ? res[0] : res;
  const amOrderId = created?.order_id || null;
  // Make sure the status stuck (AM may default new orders to Approved).
  if (amOrderId && String(created?.credit_status || "") !== header.credit_status) {
    try { await amPut(`orders/${amOrderId}`, { order_id: String(amOrderId), credit_status: header.credit_status }); }
    catch (e) { console.error(JSON.stringify({ event: "credit_status_update_failed", amOrderId, want: header.credit_status, error: e.message })); }
  }
  // Keep the AM customer's Shipping Instructions in step with what they typed at checkout.
  if (shipInstr !== null && !me.t) {
    try { await updateContact(me, { shipping_info: shipInstr }); }
    catch (e) { console.error(JSON.stringify({ event: "ship_instr_sync_failed", ambassador: me.n, error: e.message })); }
  }
  const units = lines.reduce((t, l) => t + l.qty, 0);
  if (!recent.has(ambKey(me))) recent.set(ambKey(me), []);
  recent.get(ambKey(me)).push({ amOrderId: String(amOrderId || orderId), date: new Date().toLocaleDateString("en-US"), retail, units, at: Date.now() });
  spentCache.delete(ambKey(me)); histCache.delete(ambKey(me)); seasonsCache = null;
  const out = { ok: true, orderId, amOrderId, spent: Math.round(total * 100) / 100, pending: overAllowance };
  if (orderId) seen.set(orderId, out);
  console.log(JSON.stringify({ event: "order_created", orderId, amOrderId, creditStatus: header.credit_status }));
  // Every order posts to Slack. Over-allowance orders get a red bar, a red "OVER" line and the usual tags; others a green bar.
  const kind = overAllowance ? "pending" : "orders", overBy = total - Number(me.a);
  if (!/(^|,)\s*-orders/.test(process.env.SLACK_NOTIFY || "")) notify(kind,
    `${me.t ? "[TEST] " : ""}${overAllowance ? `Order OVER allowance by $${overBy.toFixed(2)} (Pending)` : "New order"}: ${me.n}`, [
    { type: "header", text: { type: "plain_text", text: `${me.t ? "[TEST] " : ""}${overAllowance ? "🔴 Order over allowance: Pending review" : "🟢 New ambassador order"}` } },
    ...(overAllowance ? [{ type: "section", text: { type: "mrkdwn", text: `:red_circle: *OVER BY $${overBy.toFixed(2)}*  ·  season total $${total.toFixed(2)} of $${Number(me.a).toFixed(2)}` } }] : []),
    fieldsBlock([["Ambassador", me.n], ["AM order", String(amOrderId || "")], ["PO", me.po], ["This order", `$${retail.toFixed(2)} retail, ${units} units`],
      ["Season total", `$${total.toFixed(2)} of $${Number(me.a).toFixed(2)}${overAllowance ? ` (over by $${overBy.toFixed(2)})` : ` ($${(-overBy).toFixed(2)} left)`}`], ["Fulfillment", fulfil]]),
    ...(overAllowance ? [ctx("Approve or adjust it in ApparelMagic (credit status is Pending).")] : []),
    // Approve button: the click goes to Jetty Distro Bot's own server (the warehouse app), which approves the order in AM.
    // Hidden until that side is ready: Railway variable SLACK_APPROVE_BUTTON=1.
    ...(overAllowance && amOrderId && process.env.SLACK_APPROVE_BUTTON === "1" ? [{ type: "actions", block_id: "amb_approve_" + amOrderId, elements: [{
      type: "button", action_id: "amb_approve", style: "primary", text: { type: "plain_text", text: "Approve in AM" },
      value: JSON.stringify({ v: 1, order_id: String(amOrderId), customer_po: me.po, ambassador: me.n, test: !!me.t, season_total: +total.toFixed(2), allowance: +Number(me.a).toFixed(2), over_by: +overBy.toFixed(2) }),
      confirm: { title: { type: "plain_text", text: "Approve this order?" }, text: { type: "mrkdwn", text: `Set AM order ${amOrderId} for ${me.n} to *Approved*. It's $${overBy.toFixed(2)} over their allowance.` },
        confirm: { type: "plain_text", text: "Approve" }, deny: { type: "plain_text", text: "Cancel" } } }] }] : []),
  ], me.t, overAllowance ? "#D93025" : "#2D7A4B");
  return out;
}

/* ---------- http ---------- */
const TYPES = { ".html": "text/html; charset=utf-8", ".json": "application/json", ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".png": "image/png", ".webp": "image/webp", ".txt": "text/plain", ".css": "text/css", ".js": "text/javascript", ".svg": "image/svg+xml", ".webmanifest": "application/manifest+json" };
const PUBLIC = /^\/(index\.html|robots\.txt|manifest\.webmanifest|(img|brand)\/[^/]+\.(jpg|jpeg|png|webp))?$/i;
function send(res, status, body, type = "application/json") {
  res.writeHead(status, { "Content-Type": type, "Cache-Control": "no-store", "X-Robots-Tag": "noindex" });
  res.end(typeof body === "string" || Buffer.isBuffer(body) ? body : JSON.stringify(body));
}
http.createServer(async (req, res) => {
  const url = new URL(req.url, "http://x");
  try {
    if (req.method === "POST" && url.pathname === "/api/login") {
      const ip = String(req.headers["x-forwarded-for"] || req.socket.remoteAddress || "").split(",")[0].trim();
      if (tooMany(ip)) return send(res, 429, { ok: false });
      let raw = ""; for await (const c of req) { raw += c; if (raw.length > 2000) return send(res, 413, { ok: false }); }
      let pw = ""; try { pw = String(JSON.parse(raw).password || ""); } catch (e) {}
      const a = crypto.createHash("sha256").update(pw).digest(), b = crypto.createHash("sha256").update(SITE_PASSWORD).digest();
      if (!SITE_PASSWORD || !crypto.timingSafeEqual(a, b)) return send(res, 401, { ok: false });
      res.setHeader("Set-Cookie", `jas_auth=${authCookie()}; Path=/; Max-Age=${AUTH_DAYS * 86400}; HttpOnly; Secure; SameSite=Lax`);
      return send(res, 200, { ok: true });
    }
    // Everything except the login page's own logo/pattern needs the site password.
    if (url.pathname === "/manifest.webmanifest" && /^[A-Z0-9]{8,32}$/.test(url.searchParams.get("k") || "")) {
      // "Add to Home Screen" from someone's link: the icon opens straight to that link (iPad home-screen apps don't share Safari's saved link)
      try { const m = JSON.parse(fs.readFileSync(path.join(ROOT, "manifest.webmanifest"), "utf8")); m.start_url = "/#" + url.searchParams.get("k"); m.id = "/";
        if (RSTATE.store && url.searchParams.get("k") === RSTATE.store.code) { m.name = "Jetty Exchanges"; m.short_name = "Exchanges"; }
        return send(res, 200, JSON.stringify(m), "application/manifest+json"); } catch (e) {}
    }
    if (url.pathname === "/favicon.ico") return fs.readFile(path.join(ROOT, "brand/favicon-48.png"), (e, b) => send(res, e ? 404 : 200, e ? "" : b, "image/png"));
    if (!isAuthed(req) && !/^\/(brand\/[^/]+\.png|manifest\.webmanifest)$/.test(url.pathname)) {
      if (url.pathname.startsWith("/api/")) return send(res, 401, { ok: false, error: "Please sign in again." });
      return fs.readFile(path.join(ROOT, "login.html"), (err, buf) => send(res, err ? 500 : 200, err ? "Error" : buf, "text/html; charset=utf-8"));
    }
    if (req.method === "POST" && url.pathname === "/api/order") {
      if (!AM_TOKEN && !DRY_RUN) return send(res, 503, { ok: false, error: "Online ordering isn't switched on yet." });
      let raw = ""; for await (const c of req) { raw += c; if (raw.length > 100000) return send(res, 413, { ok: false }); }
      try { return send(res, 200, await handleOrder(JSON.parse(raw))); }
      catch (e) {
        console.error(JSON.stringify({ event: "order_error", error: e.message }));
        return send(res, e.status || (e.message === "bad_code" || e.code === "ENOENT" ? 403 : 502), { ok: false, error: e.status ? e.message : "We couldn't send your order to our system." });
      }
    }
    if (req.method === "POST" && url.pathname === "/api/spent") {
      if (!AM_TOKEN) return send(res, 503, { ok: false });
      let raw = ""; for await (const c of req) { raw += c; if (raw.length > 2000) return send(res, 413, { ok: false }); }
      try {
        const me = unlock(String(JSON.parse(raw).code || "").toUpperCase());
        if (!me.amc) return send(res, 200, { ok: true, spent: 0, orders: [] });
        return send(res, 200, { ok: true, ...(await seasonSpend(me)) });
      } catch (e) {
        console.error(JSON.stringify({ event: "spent_error", error: e.message }));
        return send(res, e.message === "bad_code" || e.code === "ENOENT" ? 403 : 502, { ok: false });
      }
    }
    if (req.method === "POST" && url.pathname === "/api/me") {   // {code} -> this person's details (and the full list for Jetty Admin)
      let raw = ""; for await (const c of req) { raw += c; if (raw.length > 2000) return send(res, 413, { ok: false }); }
      try { if (!rosterAt) await Promise.race([rosterReady, new Promise(r => setTimeout(r, 8000))]); const me = unlock(JSON.parse(raw).code); const { code, ...out } = me; return send(res, 200, { ok: true, me: out }); }
      catch (e) { return send(res, 403, { ok: false }); }
    }
    if (req.method === "POST" && url.pathname.startsWith("/api/exchange/")) {
      let raw = ""; for await (const c of req) { raw += c; if (raw.length > 60000) return send(res, 413, { ok: false }); }
      const action = url.pathname.slice("/api/exchange/".length);
      try {
        const body = JSON.parse(raw), me = unlock(body.code);
        const staff = !!me.admin, store = !!me.store;
        if (!staff && !store) return send(res, 403, { ok: false });
        if (action === "warehouses") return send(res, 200, { ok: true, warehouses: await warehouseList() });
        if (action === "invoices") {
          const amb = liveRoster().find(r => r.id === String(body.as)); if (!amb) return send(res, 404, { ok: false, error: "Ambassador not found." });
          return send(res, 200, { ok: true, invoices: await ambInvoices(amb) });
        }
        if (action === "lookup") return send(res, 200, { ok: true, items: await skuLookup(body.q) });
        if (action === "suggest") return send(res, 200, { ok: true, items: await productSuggest(body.q) });
        if (action === "submit") {
          const amb = liveRoster().find(r => r.id === String(body.as)); if (!amb) return send(res, 404, { ok: false, error: "Ambassador not found." });
          const whs = await warehouseList(), wn = id => (whs.find(w => w.id === String(id)) || {}).name;
          if (!wn(body.takenFrom) || !wn(body.returnedTo)) return send(res, 400, { ok: false, error: "Pick the warehouses." });
          const inv = (await ambInvoices(amb)).find(i => i.invoiceId === String(body.invoiceId)); if (!inv) return send(res, 400, { ok: false, error: "Pick the order they're exchanging from." });
          const returned = (body.returned || []).map(r => { const l = inv.lines.find(x => x.itemId === String(r.itemId)); const q = parseInt(r.qty, 10);
            return l && q > 0 && q <= l.left ? { itemId: l.itemId, skuId: l.skuId, style: l.style, desc: l.desc, color: l.color, size: l.size, qty: q, price: l.price } : null; }).filter(Boolean);
          const taken = [];
          for (const t of body.taken || []) { const q = parseInt(t.qty, 10); if (!(q > 0 && q < 50)) continue;
            const hit = (await skuLookup(t.upc || t.style)).find(x => x.skuId === String(t.skuId)); if (!hit) return send(res, 400, { ok: false, error: `Couldn't find ${t.style || t.upc} in AM.` });
            taken.push({ skuId: hit.skuId, upc: hit.upc, style: hit.style, desc: hit.desc, color: hit.color, size: hit.size, qty: q, price: hit.price }); }
          if (!returned.length && !taken.length) return send(res, 400, { ok: false, error: "Add the items being returned and taken." });
          const x = { id: "EX-" + Date.now().toString(36).toUpperCase(), at: new Date().toISOString(), by: clip(body.by, 60) || (store ? "Flagship staff" : me.n), notes: clip(body.notes, 1000),
            amb: { id: amb.id, n: amb.n, amc: amb.amc }, invoiceId: inv.invoiceId, orderId: inv.orderId, po: inv.po, season: inv.season,
            takenFrom: String(body.takenFrom), takenFromName: wn(body.takenFrom), returnedTo: String(body.returnedTo), returnedToName: wn(body.returnedTo),
            returned, taken, status: "Pending", am: {} };
          const list = readEx(); list.unshift(x); writeEx(list.slice(0, 500));
          notify("exchanges", `Flagship exchange for ${amb.n} needs your approval: $${returned.reduce((n, l) => n + l.qty * l.price, 0).toFixed(2)} returned, $${taken.reduce((n, l) => n + l.qty * l.price, 0).toFixed(2)} taken`, exSlackBlocks(x, "Ambassador exchange: needs approval"));
          return send(res, 200, { ok: true, exchange: x });
        }
        if (action === "list") return send(res, 200, { ok: true, exchanges: store ? readEx().slice(0, 30).map(({ am, ...x }) => x) : readEx() });
        if (!staff) return send(res, 403, { ok: false });
        if (action === "store-link") {
          if (body.reset || !RSTATE.store) { RSTATE.store = { code: newCode(), created: new Date().toISOString() }; saveRState(); }
          return send(res, 200, { ok: true, link: `${SITE()}/#${RSTATE.store.code}` });
        }
        const list = readEx(), x = list.find(e => e.id === String(body.id)); if (!x) return send(res, 404, { ok: false });
        if (action === "delete") { writeEx(list.filter(e => e.id !== x.id)); console.log(JSON.stringify({ event: "exchange_deleted", id: x.id, amb: x.amb.n, status: x.status })); return send(res, 200, { ok: true }); }
        if (action === "reject") { x.status = "Rejected"; x.decidedAt = new Date().toISOString(); writeEx(list); return send(res, 200, { ok: true, exchange: x }); }
        if (action === "approve") {
          if (x.status === "Approved") return send(res, 200, { ok: true, exchange: x });
          x.status = "Working"; writeEx(list);
          try { x.am.log = (x.am.log || []).concat(await applyExchange(x)); x.status = x.am.warn && x.am.warn.length ? "Needs attention" : "Approved"; x.am.error = ""; }
          catch (e) { x.status = "Needs attention"; x.am.error = e.message.slice(0, 300); console.error(JSON.stringify({ event: "exchange_failed", id: x.id, error: e.message })); }
          x.decidedAt = new Date().toISOString(); writeEx(list);
          histCache.clear(); spentCache.clear();
          return send(res, 200, { ok: true, exchange: x });
        }
        return send(res, 404, { ok: false });
      } catch (e) {
        console.error(JSON.stringify({ event: "exchange_error", action, error: e.message }));
        return send(res, e.message === "bad_code" || e.code === "ENOENT" ? 403 : 502, { ok: false, error: e.message === "bad_code" ? "Link not recognized." : "Couldn't reach our system. Try again." });
      }
    }
    if (req.method === "POST" && url.pathname.startsWith("/api/gear/")) {   // extra gear: ambassadors see their own; Jetty Admin logs and edits
      let raw = ""; for await (const c of req) { raw += c; if (raw.length > 60000) return send(res, 413, { ok: false }); }
      const action = url.pathname.slice("/api/gear/".length);
      try {
        const body = JSON.parse(raw), me = unlock(body.code), list = readGear();
        if (action === "list") {
          if (me.admin) return send(res, 200, { ok: true, gear: body.as ? list.filter(g => g.ambId === String(body.as)) : list });
          if (!me.id || me.store) return send(res, 200, { ok: true, gear: [] });
          return send(res, 200, { ok: true, gear: list.filter(g => g.ambId === me.id).map(({ createdBy, ...g }) => g) });
        }
        if (!me.admin) return send(res, 403, { ok: false });
        if (action === "save") {
          const e = body.entry || {}, amb = liveRoster().find(r => r.id === String(e.ambId));
          if (!amb) return send(res, 404, { ok: false, error: "Ambassador not found." });
          const items = (Array.isArray(e.items) ? e.items : []).map(cleanGearItem).filter(Boolean).slice(0, 60);
          if (!items.length) return send(res, 400, { ok: false, error: "Add at least one item." });
          const date = /^\d{4}-\d{2}-\d{2}$/.test(String(e.date || "")) ? e.date : new Date().toLocaleDateString("en-CA", { timeZone: "America/New_York" });
          const rec = { ambId: amb.id, ambName: amb.n, date, type: GEAR_TYPES.includes(e.type) ? e.type : "Sample", by: clip(e.by, 60), note: clip(e.note, 1000), items };
          let cur = e.id && list.find(g => g.id === String(e.id));
          if (cur) Object.assign(cur, rec, { updated: new Date().toISOString() });
          else { cur = { id: "XG-" + Date.now().toString(36).toUpperCase(), ...rec, created: new Date().toISOString(), createdBy: me.n }; list.unshift(cur); }
          writeJson(GEAR_FILE(), list);
          console.log(JSON.stringify({ event: "extra_gear_saved", id: cur.id, amb: amb.n, units: items.reduce((n, i) => n + i.qty, 0) }));
          return send(res, 200, { ok: true, entry: cur });
        }
        if (action === "delete") { writeJson(GEAR_FILE(), list.filter(g => g.id !== String(body.id))); return send(res, 200, { ok: true }); }
        return send(res, 404, { ok: false });
      } catch (e) {
        console.error(JSON.stringify({ event: "gear_error", action, error: e.message }));
        return send(res, e.message === "bad_code" || e.code === "ENOENT" ? 403 : 500, { ok: false, error: "Couldn't save that. Try again." });
      }
    }
    if (req.method === "POST" && url.pathname.startsWith("/api/cut/")) {
      let raw = ""; for await (const c of req) { raw += c; if (raw.length > 200000) return send(res, 413, { ok: false }); }
      const action = url.pathname.slice("/api/cut/".length);
      try {
        const body = JSON.parse(raw), me = unlock(body.code);
        if (action === "list") {   // everyone: the store hides these; an ambassador also gets their own "removed from your order" note
          const notes = readJson(path.join(DATA_DIR, "cut-notices.json"), {}), mine = me.id && notes[me.id] && !notes[me.id].seen ? notes[me.id] : null;
          return send(res, 200, { ok: true, styles: readCut().styles, notice: mine });
        }
        if (action === "seen") { const f = path.join(DATA_DIR, "cut-notices.json"), notes = readJson(f, {}); if (me.id && notes[me.id]) { notes[me.id].seen = true; writeJson(f, notes); } return send(res, 200, { ok: true }); }
        if (!me.admin) return send(res, 403, { ok: false });
        if (action === "get") { const tasks = readJson(CUT_TASKS(), []);
          return send(res, 200, { ok: true, ...readCut(), runs: readJson(CUT_RUNS(), []).slice(0, 10), tasks: tasks.filter(t => t.status === "open"), doneTasks: tasks.filter(t => t.status === "done").slice(0, 20) }); }
        if (action === "save") {
          const styles = [...new Set(String(body.text || "").toUpperCase().split(/[\s,;]+/).map(x => x.trim()).filter(x => /^[A-Z0-9][A-Z0-9-]{3,39}$/.test(x)))];
          writeJson(CUT_FILE(), { styles, updated: new Date().toISOString(), by: me.n });
          return send(res, 200, { ok: true, styles });
        }
        const self = { id: me.id, n: me.n, e: me.e, a: me.a, amc: me.amc, po: me.po, pa: me.pa || {}, code: String(body.code || "").toUpperCase() };
        if (action === "scan") return send(res, 200, { ok: true, orders: await cutScan(self) });
        if (action === "apply") return send(res, 200, { ok: true, run: await cutApply(body.orderIds, me.n, self) });
        if (action === "finish") return send(res, 200, { ok: true, run: await cutFinish(Array.isArray(body.ids) ? body.ids.map(String) : null, me.n, self), tasks: readJson(CUT_TASKS(), []).filter(t => t.status === "open") });
        return send(res, 404, { ok: false });
      } catch (e) {
        console.error(JSON.stringify({ event: "cut_error", action, error: e.message }));
        return send(res, e.message === "bad_code" || e.code === "ENOENT" ? 403 : 502, { ok: false, error: "Couldn't reach our system. Try again." });
      }
    }
    if (req.method === "POST" && url.pathname === "/api/admin/roster") {   // {code, refresh?} staff: re-read AM now
      let raw = ""; for await (const c of req) { raw += c; if (raw.length > 2000) return send(res, 413, { ok: false }); }
      try {
        const body = JSON.parse(raw), me = unlock(body.code); if (!me.admin) return send(res, 403, { ok: false });
        if (body.refresh) await refreshRoster();
        return send(res, 200, { ok: true, roster: liveRoster(), at: rosterAt, error: rosterErr, waitingForCarryOver: !RSTATE.seeded });
      } catch (e) { return send(res, 403, { ok: false }); }
    }
    if (req.method === "POST" && url.pathname === "/api/contact") {   // {code, as?, update?}
      if (!AM_TOKEN) return send(res, 503, { ok: false, error: "Not connected to our system yet." });
      let raw = ""; for await (const c of req) { raw += c; if (raw.length > 8000) return send(res, 413, { ok: false }); }
      try {
        const body = JSON.parse(raw);
        let me = unlock(String(body.code || "").toUpperCase());
        if (body.as) {
          if (!me.admin || !Array.isArray(me.roster)) return send(res, 403, { ok: false });
          const who = me.roster.find(r => r.id === String(body.as));
          if (!who) return send(res, 404, { ok: false });
          me = { id: who.id, n: who.n, amc: who.amc, t: who.t };
        }
        if (!me.amc) return send(res, 200, { ok: true, contact: null });
        if (body.update && me.t) return send(res, 400, { ok: false, error: "Test accounts can't change AM customer info." });
        if (body.update) return send(res, 200, { ok: true, contact: await updateContact(me, cleanContact(body.update)) });
        return send(res, 200, { ok: true, contact: contactOut((await amCustomer(me.amc)).c) });
      } catch (e) {
        console.error(JSON.stringify({ event: "contact_error", error: e.message }));
        return send(res, e.status || (e.message === "bad_code" || e.code === "ENOENT" ? 403 : 502), { ok: false, error: e.status ? e.message : "We couldn't reach our system. Try again in a minute." });
      }
    }
    if (req.method === "POST" && url.pathname === "/api/history") {
      if (!AM_TOKEN) return send(res, 503, { ok: false });
      let raw = ""; for await (const c of req) { raw += c; if (raw.length > 2000) return send(res, 413, { ok: false }); }
      try {
        const body = JSON.parse(raw);
        let me = unlock(String(body.code || "").toUpperCase());
        if (body.as) {                                   // admin looking at another ambassador
          if (!me.admin || !Array.isArray(me.roster)) return send(res, 403, { ok: false });
          const who = me.roster.find(r => r.id === String(body.as));
          if (!who) return send(res, 404, { ok: false });
          me = { n: who.n, a: who.a, amc: who.amc, po: who.po, pa: who.pa || {} };
        }
        if (!me.amc) return send(res, 200, { ok: true, name: me.n, seasons: [] });
        return send(res, 200, { ok: true, ...(await history(me, !!body.fresh)) });
      } catch (e) {
        console.error(JSON.stringify({ event: "history_error", error: e.message }));
        return send(res, e.message === "bad_code" || e.code === "ENOENT" ? 403 : 502, { ok: false });
      }
    }
    if (req.method === "POST" && url.pathname.startsWith("/api/requests/")) {
      let raw = ""; for await (const c of req) { raw += c; if (raw.length > 20000) return send(res, 413, { ok: false }); }
      try {
        const body = JSON.parse(raw);
        const me = unlock(String(body.code || "").toUpperCase());
        const action = url.pathname.slice("/api/requests/".length);
        if (action === "new") return send(res, 200, { ok: true, request: newRequest(me, body.request || {}) });
        if (action === "mine") return send(res, 200, { ok: true, requests: readRequests().filter(r => r.who.id === me.id).reverse() });
        if (!me.admin) return send(res, 403, { ok: false });
        if (action === "all") return send(res, 200, { ok: true, requests: readRequests().reverse() });
        if (action === "slack") return send(res, 200, { ok: true, ready: !!SLACK_URL, events: [...SLACK_ON], mentions: SLACK_MENTIONS });
        if (action === "slack-test") {
          if (!SLACK_URL) return send(res, 503, { ok: false, error: "Add SLACK_WEBHOOK_URL in Railway first." });
          const names = { requests: "Gear requests", uploads: "Content uploads", pending: "Orders over allowance", orders: "Every order" };
          const lines = [...SLACK_ON].map(k => `• ${names[k] || k}: ${(SLACK_MENTIONS[k] || []).map(id => `<@${id}>`).join(" ") || "no one tagged"}`).join("\n");
          try { await postSlack("Jetty Ambassador is connected to this channel.", [{ type: "section", text: { type: "mrkdwn", text: `:white_check_mark: *Jetty Ambassador* is connected to this channel.\nAlerts and who gets tagged:\n${lines}` } }]);
            return send(res, 200, { ok: true }); } catch (e) { return send(res, 502, { ok: false, error: e.message.slice(0, 200) }); }
        }
        if (action === "email") return send(res, 200, { ok: true, ready: mailReady(), from: mailSaved()?.email || "", to: MAIL_TO, canConnect: !!(GO.id && GO.secret) });
        if (action === "email-connect") { if (!GO.id || !GO.secret) return send(res, 503, { ok: false, error: "Add GOOGLE_OAUTH_CLIENT_ID and GOOGLE_OAUTH_CLIENT_SECRET in Railway first." });
          return send(res, 200, { ok: true, url: connectUrl(req, "gmail") }); }
        if (action === "email-test") {
          try { await sendMail({ to: MAIL_TO, subject: "[TEST] Jetty Ambassador email is working", text: `This is a test from Jetty Ambassador.\nGear requests will be emailed to: ${MAIL_TO.join(", ")}` });
            return send(res, 200, { ok: true, to: MAIL_TO }); }
          catch (e) { return send(res, 502, { ok: false, error: /insufficient|scope|403/i.test(e.message) ? "Gmail refused. Make sure the Gmail API is enabled in the Cloud project, then reconnect." : e.message.slice(0, 200) }); }
        }
        if (action === "delete") { const list = readRequests(); writeRequests(list.filter(x => x.id !== body.id)); return send(res, 200, { ok: true }); }
        if (action === "clear") { const n = readRequests().length; writeRequests([]); console.log(JSON.stringify({ event: "gear_requests_cleared", count: n })); return send(res, 200, { ok: true, removed: n }); }
        if (action === "status") {
          const list = readRequests(), r = list.find(x => x.id === body.id);
          if (!r || !["Open", "Sent", "Done", "Declined"].includes(body.status)) return send(res, 400, { ok: false });
          r.status = body.status; r.statusAt = new Date().toISOString(); writeRequests(list);
          return send(res, 200, { ok: true, request: r });
        }
        return send(res, 404, { ok: false });
      } catch (e) {
        if (e.status) return send(res, e.status, { ok: false, error: e.message });
        console.error(JSON.stringify({ event: "request_error", error: e.message }));
        return send(res, e.message === "bad_code" || e.code === "ENOENT" ? 403 : 500, { ok: false, error: "Something went wrong. Try again." });
      }
    }
    if (req.method === "POST" && url.pathname.startsWith("/api/uploads/")) {
      let raw = ""; for await (const c of req) { raw += c; if (raw.length > 200000) return send(res, 413, { ok: false }); }
      try {
        const body = JSON.parse(raw), me = unlock(String(body.code || "").toUpperCase()), action = url.pathname.slice("/api/uploads/".length);
        const origin = req.headers.origin || `https://${req.headers.host}`;
        if (action === "start") return send(res, 200, { ok: true, ...(await startUpload(me, body.form || {}, body.files || [], origin)) });
        if (action === "finish") return send(res, 200, { ok: true, ...(await finishUpload(me, String(body.uploadId || ""), body.results)) });
        if (action === "options") return send(res, 200, { ok: true, ...(await uploadOptions()), self: me.n, today: todayET() });
        if (action === "mine") return send(res, 200, { ok: true, enabled: googleReady(), uploads: readJson(UPLOADS_FILE(), []).filter(r => r.who.id === me.id).reverse() });
        if (action === "all") { if (!me.admin) return send(res, 403, { ok: false }); return send(res, 200, { ok: true, enabled: googleReady(),
          google: { mode: googleMode(), account: googleMode() === "account" ? oauthSaved().email : SA ? SA.client_email : "", canConnect: !!(GO.id && GO.secret) },
          uploads: readJson(UPLOADS_FILE(), []).reverse() }); }
        if (action === "connect") { if (!me.admin) return send(res, 403, { ok: false });
          if (!GO.id || !GO.secret) return send(res, 503, { ok: false, error: "Add GOOGLE_OAUTH_CLIENT_ID and GOOGLE_OAUTH_CLIENT_SECRET in Railway first." });
          return send(res, 200, { ok: true, url: connectUrl(req) }); }
        return send(res, 404, { ok: false });
      } catch (e) {
        if (e.status) return send(res, e.status, { ok: false, error: e.message });
        console.error(JSON.stringify({ event: "upload_error", error: e.message, cause: explainDrive(e.message) }));
        let staff = false; try { const m = unlock(String(JSON.parse(raw).code || "").toUpperCase()); staff = !!(m.admin || m.t); } catch (x) {}
        return send(res, e.message === "bad_code" || e.code === "ENOENT" ? 403 : 502, { ok: false,
          error: staff ? "Upload setup problem: " + explainDrive(e.message) : "The upload couldn't be set up. Try again in a minute." });
      }
    }
    if (req.method === "POST" && url.pathname === "/api/email-attach") {   // raw file body; X-Jas-Code header; ?tpl=&name=
      try {
        const me = unlock(String(req.headers["x-jas-code"] || "").toUpperCase());
        if (!me.admin) return send(res, 403, { ok: false });
        const d = readTemplates(), t = d.templates.find(x => x.id === url.searchParams.get("tpl"));
        if (!t) return send(res, 404, { ok: false, error: "Save the template first, then add files." });
        const used = (t.attachments || []).reduce((n, a) => n + (a.size || 0), 0), chunks = []; let size = 0;
        for await (const c of req) { size += c.length; if (used + size > ATT_MAX_TOTAL) return send(res, 413, { ok: false, error: "Attachments on one email can add up to 18 MB at most." }); chunks.push(c); }
        if (!size) return send(res, 400, { ok: false, error: "That file is empty." });
        const name = clip(String(url.searchParams.get("name") || "file").replace(/[\r\n"\\/]/g, " "), 150) || "file";
        const att = { id: crypto.randomBytes(9).toString("hex"), name, type: clip(String(req.headers["content-type"] || "application/octet-stream"), 100), size };
        fs.mkdirSync(ATT_DIR(), { recursive: true }); fs.writeFileSync(attPath(att.id), Buffer.concat(chunks));
        t.attachments = (t.attachments || []).concat(att); writeTemplates(d);
        console.log(JSON.stringify({ event: "email_attachment_added", template: t.name, file: name, size }));
        return send(res, 200, { ok: true, attachments: t.attachments });
      } catch (e) {
        console.error(JSON.stringify({ event: "email_attach_error", error: e.message }));
        return send(res, e.message === "bad_code" || e.code === "ENOENT" ? 403 : 500, { ok: false, error: "Couldn't add that file. Try again." });
      }
    }
    if (req.method === "POST" && url.pathname.startsWith("/api/emails/")) {
      let raw = ""; for await (const c of req) { raw += c; if (raw.length > 300000) return send(res, 413, { ok: false }); }
      try {
        const body = JSON.parse(raw), me = unlock(String(body.code || "").toUpperCase()), action = url.pathname.slice("/api/emails/".length);
        if (!me.admin || !Array.isArray(me.roster)) return send(res, 403, { ok: false });
        const d = readTemplates(), roster = me.roster;
        const sample = roster.find(r => r.id === body.ambassadorId) || roster[0] || { n: "Sample Ambassador", a: 500, code: "SAMPLECODE", e: "" };
        if (action === "list") return send(res, 200, { ok: true, templates: d.templates, sends: d.sends.slice(-40).reverse(), placeholders: PLACEHOLDERS,
          mail: { ready: mailReady(), from: mailSaved()?.email || "" }, passwordSet: !!SITE_PASSWORD });
        if (action === "save") {
          const t = body.template || {}; const name = clip(t.name, 120), subject = clip(t.subject, 300), text = String(t.body || "").slice(0, 20000);
          if (!name || !subject || !text.trim()) return send(res, 400, { ok: false, error: "A template needs a name, subject and message." });
          let cur = d.templates.find(x => x.id === t.id);
          if (!cur) { cur = { id: "t" + Date.now().toString(36) }; d.templates.push(cur); }
          Object.assign(cur, { name, subject, body: text, updated: new Date().toISOString() });
          writeTemplates(d); return send(res, 200, { ok: true, template: cur });
        }
        if (action === "delete") { dropAtts((d.templates.find(x => x.id === body.id) || {}).attachments); d.templates = d.templates.filter(x => x.id !== body.id); if (!d.templates.length) d.templates = DEFAULT_TEMPLATES.map(t => ({ ...t })); writeTemplates(d); return send(res, 200, { ok: true }); }
        if (action === "reset") { const def = DEFAULT_TEMPLATES.find(x => x.id === body.id); if (!def) return send(res, 404, { ok: false });
          const i = d.templates.findIndex(x => x.id === body.id); if (i >= 0) d.templates[i] = { ...def, attachments: d.templates[i].attachments || [] }; else d.templates.push({ ...def }); writeTemplates(d); return send(res, 200, { ok: true, template: def }); }
        if (action === "detach") {
          const t = d.templates.find(x => x.id === body.id); if (!t) return send(res, 404, { ok: false });
          dropAtts((t.attachments || []).filter(a => a.id === body.attId)); t.attachments = (t.attachments || []).filter(a => a.id !== body.attId);
          writeTemplates(d); return send(res, 200, { ok: true, attachments: t.attachments });
        }
        if (action === "preview") {
          const t = body.template || d.templates.find(x => x.id === body.id); if (!t) return send(res, 404, { ok: false });
          return send(res, 200, { ok: true, to: ambEmails(sample), name: sample.n, ...renderTemplate(t, sample) });
        }
        if (action === "send") {
          if (!mailReady()) return send(res, 503, { ok: false, error: "Connect Jon's Gmail first (Photo Gear Requests → Jon's Gmail → Connect)." });
          const t = d.templates.find(x => x.id === body.id); if (!t) return send(res, 404, { ok: false, error: "Save the template first." });
          if (body.test) {     // test: rendered for one ambassador but delivered to the given address (default: the sender)
            const to = clip(body.testTo || mailSaved()?.email || MAIL_FROM, 200); const m = renderTemplate(t, sample);
            await sendMail({ to, subject: "[TEST] " + m.subject, text: m.text, html: m.html, attachments: attFiles(t) }); return send(res, 200, { ok: true, test: true, to });
          }
          const ids = new Set(Array.isArray(body.ambassadorIds) ? body.ambassadorIds : []);
          const targets = roster.filter(r => ids.has(r.id));
          if (!targets.length) return send(res, 400, { ok: false, error: "Pick at least one ambassador." });
          const results = [], files = attFiles(t);
          for (const a of targets) {          // one email per ambassador, each with only their own link
            const to = ambEmails(a);
            if (!to.length) { results.push({ id: a.id, n: a.n, ok: false, error: "no email on file" }); continue; }
            try { const m = renderTemplate(t, a); await sendMail({ to, subject: m.subject, text: m.text, html: m.html, attachments: files }); results.push({ id: a.id, n: a.n, ok: true }); }
            catch (e) { results.push({ id: a.id, n: a.n, ok: false, error: e.message.slice(0, 160) }); }
            await new Promise(r => setTimeout(r, 250));
          }
          const rec = { id: "S" + Date.now().toString(36), at: new Date().toISOString(), templateId: t.id, templateName: t.name, subject: t.subject,
            sent: results.filter(r => r.ok).length, failed: results.filter(r => !r.ok).length, results };
          d.sends.push(rec); writeTemplates(d);
          console.log(JSON.stringify({ event: "emails_sent", template: t.name, sent: rec.sent, failed: rec.failed }));
          return send(res, 200, { ok: true, ...rec });
        }
        return send(res, 404, { ok: false });
      } catch (e) {
        console.error(JSON.stringify({ event: "emails_error", error: e.message }));
        return send(res, e.message === "bad_code" || e.code === "ENOENT" ? 403 : 500, { ok: false, error: e.message.slice(0, 200) });
      }
    }
    if (req.method === "POST" && url.pathname === "/api/admin/seasons") {
      let raw = ""; for await (const c of req) { raw += c; if (raw.length > 2000) return send(res, 413, { ok: false }); }
      try {
        const body = JSON.parse(raw), me = unlock(String(body.code || "").toUpperCase());
        if (!me.admin || !Array.isArray(me.roster)) return send(res, 403, { ok: false });
        return send(res, 200, { ok: true, seasons: await seasonOverview(me.roster, !!body.fresh) });
      } catch (e) { console.error(JSON.stringify({ event: "seasons_error", error: e.message })); return send(res, 502, { ok: false }); }
    }
    if (req.method === "POST" && url.pathname === "/api/pickup") {
      let raw = ""; for await (const c of req) { raw += c; if (raw.length > 2000) return send(res, 413, { ok: false }); }
      try {
        const body = JSON.parse(raw), me = unlock(String(body.code || "").toUpperCase()), id = String(body.order || "");
        let owner = me;
        if (body.as) {
          if (!me.admin) return send(res, 403, { ok: false });
          const w = (me.roster || []).find(r => r.id === String(body.as)); if (!w) return send(res, 404, { ok: false });
          owner = { n: w.n, a: w.a, amc: w.amc, po: w.po, pa: w.pa || {} };
        }
        histCache.delete(ambKey(owner));
        const h = await history(owner);
        const o = h.seasons.flatMap(s => s.orders).find(x => x.amOrderId === id);
        if (!o || !o.ship.canConfirm) return send(res, 409, { ok: false, error: "This order isn't ready for pickup yet." });
        const m = readPickups(); m[id] = { at: new Date().toISOString(), by: body.as ? "Jetty staff" : me.n }; writePickups(m);
        histCache.delete(ambKey(owner));
        console.log(JSON.stringify({ event: "picked_up", order: id, by: m[id].by }));
        return send(res, 200, { ok: true });
      } catch (e) { console.error(JSON.stringify({ event: "pickup_error", error: e.message })); return send(res, 500, { ok: false, error: "Couldn't save that. Try again." }); }
    }
    if (req.method === "POST" && url.pathname === "/api/debug/shipments") {
      let raw = ""; for await (const c of req) { raw += c; if (raw.length > 2000) return send(res, 413, { ok: false }); }
      try {
        const body = JSON.parse(raw), me = unlock(String(body.code || "").toUpperCase());
        if (!me.admin) return send(res, 403, { ok: false });
        const rows = await amGet("shipments/", [{ field: "order_id", operator: "=", value: String(body.order) }]);
        return send(res, 200, { ok: true, count: rows.length, sample: rows.slice(0, 2), tracking: findTracking(rows) });
      } catch (e) { return send(res, 502, { ok: false, error: e.message }); }
    }
    if (url.pathname === "/api/catalog-images") {   // AM main image for every store style (cached a day)
      if (!AM_TOKEN) return send(res, 200, { ok: true, images: {} });
      try {
        if (!catalogImgJob) catalogImgJob = productImages(CATALOG_STYLES, { catalog: true }).finally(() => { catalogImgJob = null; });
        return send(res, 200, { ok: true, images: await catalogImgJob });
      }
      catch (e) { return send(res, 200, { ok: true, images: {} }); }
    }
    if (url.pathname === "/api/places") return send(res, 200, { ok: true, places: await placeSuggestions(url.searchParams.get("q")) });
    if (url.pathname === "/api/google/callback") {
      const page = (title, msg) => `<!doctype html><meta name=viewport content="width=device-width,initial-scale=1"><title>Jetty Ambassador</title><body style="font-family:system-ui;max-width:480px;margin:12vh auto;padding:0 16px;color:#0d0f10"><h2 style="color:#43575E">${title}</h2><p>${msg}</p><p><a href="/" style="color:#43575E">Back to Jetty Ambassador</a></p></body>`;
      try { const c = await finishConnect(req, url);
        return send(res, 200, c.kind === "gmail" ? page("Email connected", `Notification emails will now be sent from <b>${c.email || "the approved account"}</b>. You can close this page.`)
          : page("Google Drive connected", `Uploads will now go to Drive as <b>${c.email || "the approved account"}</b>. You can close this page.`), "text/html; charset=utf-8"); }
      catch (e) { return send(res, 400, page("Couldn't connect Google Drive", String(e.message).replace(/</g, "&lt;")), "text/html; charset=utf-8"); }
    }
    if (url.pathname === "/api/health/drive") return send(res, 200, googleReady() ? await driveCheck() : { ok: false, problem: explainDrive("") });
    if (url.pathname === "/api/health") {
      const out = { ok: true, build: BUILD, liveTracking: !!EASYPOST, slackReady: !!SLACK_URL, slackEvents: [...SLACK_ON], emailReady: mailReady(), emailFrom: mailSaved()?.email || null, emailTo: MAIL_TO, uploadsEnabled: googleReady(), uploadsMode: googleMode(), uploadsAccount: googleMode() === "account" ? oauthSaved().email : SA ? SA.client_email : null, savedRequests: readRequests().length, tokenSet: !!AM_TOKEN, dryRun: DRY_RUN, dataDir: DATA_DIR, persistentStorage: DATA_DIR === "/data", subdomain: AM_BASE.split("//")[1].split(".")[0] };
      if (url.searchParams.get("check") === "1" && process.env.ADMIN_KEY && url.searchParams.get("key") === process.env.ADMIN_KEY) {
        try { out.warehouseId = await warehouseId(); out.divisionId = await divisionId(); out.amReachable = true; } catch (e) { out.amReachable = false; out.amError = e.message; }
      }
      return send(res, 200, out);
    }
    if (req.method !== "GET" && req.method !== "HEAD") return send(res, 405, { ok: false });
    const p = url.pathname === "/" ? "/index.html" : decodeURIComponent(url.pathname);
    if (!PUBLIC.test(p)) return send(res, 404, "Not found", "text/plain");
    const file = path.join(ROOT, p);
    fs.readFile(file, (err, buf) => err ? send(res, 404, "Not found", "text/plain")
      : send(res, 200, buf, TYPES[path.extname(file).toLowerCase()] || "application/octet-stream"));
  } catch (e) { console.error(e); send(res, 500, { ok: false }); }
}).listen(PORT, () => console.log(`Ambassador store on :${PORT} (AM token ${AM_TOKEN ? "set" : "missing"}${DRY_RUN ? ", DRY RUN" : ""}, password ${SITE_PASSWORD ? "on" : "OFF"})`));
