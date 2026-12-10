var OWNER_EMAIL = 'zakhirahoihub@gmail.com';
var STATUSES = ['Accepted', 'Printing', 'Ready', 'Delivered', 'Cancelled'];
var ORDER_PAY = ['Unpaid', 'Partly paid', 'Paid'];
var MAX_UPLOAD_MB = 500;                // largest file a customer may attach
var MAX_RECEIPT_MB = 25;                // largest payment receipt (JPG, PNG or PDF)
var BLOCKED = /\.(exe|bat|cmd|com|scr|msi|js|vbs|ps1|sh|apk|jar|dll)$/i;

// ---- security settings ----
var MAX_FAILS = 6, LOCK_MINUTES = 15;   // after 6 wrong passwords nobody can log in for 15 minutes
var SITE_TOKEN_HOURS = 12;              // how long a customer stays unlocked
var STAFF_TOKEN_HOURS = 4;              // how long staff stay logged in
var MAX_ORDERS_PER_HOUR = 40, MAX_UPLOADS_PER_HOUR = 30;

// Default prices (TJS). They are copied into the "Prices" tab the first time and can be edited there.
var DEFAULT_PRICES = [
  ['bw_single', 0.80, 'A4 black & white, single-sided (per sheet)'],
  ['bw_double', 1.50, 'A4 black & white, double-sided (per sheet)'],
  ['colour_single', 2.40, 'A4 colour, single-sided (per sheet)'],
  ['colour_double', 4.50, 'A4 colour, double-sided (per sheet)'],
  ['a3_bw_single', 1.20, 'A3 black & white, single-sided (per sheet)'],
  ['a3_bw_double', 2.25, 'A3 black & white, double-sided (per sheet)'],
  ['a3_colour_single', 3.60, 'A3 colour, single-sided (per sheet)'],
  ['a3_colour_double', 6.75, 'A3 colour, double-sided (per sheet)'],
  ['card_per_sheet', 1.00, 'Extra for card stock (per sheet)'],
  ['fold_per_sheet', 0.20, 'Paper folding (bi-fold) (per sheet)'],
  ['cut_a5_per_sheet', 0.10, 'Cutting to A5 (per sheet)'],
  ['binding_glue', 5.00, 'Glue binding (per copy)'],
  ['binding_spiral', 5.00, 'Spiral binding (per copy)'],
  ['staff_discount_percent', 40, 'Discount when staff print the job themselves - Staff print log (percent)'],
  ['staff_order_discount_percent', 15, 'Discount when a staff member leaves a job with the owner to print (percent)'],
  // Contact numbers shown to the customer after an order (with country code). Leave empty if not needed.
  ['contact_phone_1', "'+992501810696", 'Contact number 1 (with country code)'],
  ['contact_phone_2', '', 'Contact number 2 (optional)'],
  ['contact_phone_3', '', 'Contact number 3 (optional)'],
  ['contact_telegram', '', 'Telegram username for the Telegram button, e.g. ilhom_djumaev (optional; otherwise number 1 is used)']
];

var ORDER_HEADER = ['No.', 'Received', 'Status', 'Name', 'Phone (WhatsApp/Telegram)', 'Deadline', 'Binding',
  'Printing', 'Pages per copy', 'Copies', 'Total TJS', 'Payment', 'Paid TJS', 'Paid at', 'Files', 'Comment', 'Discount', 'Pay method', 'Receipts', 'Cash to', 'Cash note'];
var LOG_HEADER = ['Saved at', 'Work by', 'Date', 'For', 'Discount', 'Binding', 'Printing', 'Pages per copy',
  'Copies', 'Total sheets', 'Total TJS', 'Payment', 'Paid at', 'ID'];

// ---------- helpers ----------
function clean(v) { return String(v || '').replace(/[\r\n\t]+/g, ' ').substring(0, 200); }
function cleanLong(v) { return String(v || '').replace(/[\r\n\t]+/g, ' ').substring(0, 800); }
function cleanComment(v) {
  return String(v || '').replace(/\r/g, '').replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F]/g, '').substring(0, 700);
}
// Text that starts with = + - @ would be run as a formula by Google Sheets. Keep it as plain text.
function cell(v) { var s = String(v == null ? '' : v); return /^[=+\-@\t\r]/.test(s) ? "'" + s : s; }
function esc(v) { return String(v).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;'); }
function round2(n) { return Math.round((Number(n) || 0) * 100) / 100; }
function jsonOut(obj) {
  return ContentService.createTextOutput(JSON.stringify(obj)).setMimeType(ContentService.MimeType.JSON);
}
function page(html) {
  return HtmlService.createHtmlOutput(html).addMetaTag('viewport', 'width=device-width, initial-scale=1');
}
function fmtDate(v) {
  if (v instanceof Date) return Utilities.formatDate(v, Session.getScriptTimeZone(), 'yyyy-MM-dd');
  return String(v || '');
}
function monthOf(v) {
  if (v instanceof Date) return Utilities.formatDate(v, Session.getScriptTimeZone(), 'yyyy-MM');
  return String(v || '').substring(0, 7);
}
function withLock(fn) {
  var lock = LockService.getScriptLock();
  lock.waitLock(10000);
  try { return fn(); } finally { lock.releaseLock(); }
}

// ---------- security: passwords, tokens, lock-out ----------
// Script properties (Project Settings): REPORT_CODE = staff code; SITE_PASSWORD = optional password for the whole site.
function props() { return PropertiesService.getScriptProperties(); }
function secretKey() {
  var p = props(), k = p.getProperty('TOKEN_SECRET');
  if (!k) { k = Utilities.getUuid() + Utilities.getUuid(); p.setProperty('TOKEN_SECRET', k); }
  // changing a password changes the key, so every old token stops working at once
  return k + '|' + (p.getProperty('REPORT_CODE') || '') + '|' + (p.getProperty('SITE_PASSWORD') || '');
}
function sign(msg) { return Utilities.base64EncodeWebSafe(Utilities.computeHmacSha256Signature(msg, secretKey())); }
function makeToken(role, hours) {
  var m = role + '.' + (Date.now() + hours * 3600000);
  return m + '.' + sign(m);
}
function sameStr(a, b) {
  a = String(a); b = String(b);
  if (a.length !== b.length) return false;
  var d = 0;
  for (var i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}
function tokenRole(t) {
  var parts = String(t || '').split('.');
  if (parts.length !== 3) return '';
  if (!sameStr(sign(parts[0] + '.' + parts[1]), parts[2])) return '';
  if (!(Number(parts[1]) > Date.now())) return '';
  return parts[0];
}
function hasRole(t, need) {
  var r = tokenRole(t);
  return need === 'site' ? (r === 'site' || r === 'staff') : r === 'staff';
}
function siteLocked() { return !!props().getProperty('SITE_PASSWORD'); }
function lockedOut() { return Number(CacheService.getScriptCache().get('fails') || 0) >= MAX_FAILS; }
function noteFail() {
  var c = CacheService.getScriptCache();
  c.put('fails', String(Number(c.get('fails') || 0) + 1), LOCK_MINUTES * 60);
  Utilities.sleep(800);
}
function login(b) {
  if (lockedOut()) return jsonOut({ ok: false, error: 'locked', minutes: LOCK_MINUTES });
  var code = String(b.code || ''), P = props();
  var staff = P.getProperty('REPORT_CODE'), site = P.getProperty('SITE_PASSWORD');
  // two separate doors: the site door takes ONLY the site password, the staff door takes ONLY the staff code
  if (b.scope === 'site') {
    if (site && sameStr(code, site)) {
      CacheService.getScriptCache().remove('fails');
      return jsonOut({ ok: true, role: 'site', token: makeToken('site', SITE_TOKEN_HOURS) });
    }
  } else if (staff && sameStr(code, staff)) {
    CacheService.getScriptCache().remove('fails');
    return jsonOut({ ok: true, role: 'staff', token: makeToken('staff', STAFF_TOKEN_HOURS) });
  }
  noteFail();
  return jsonOut({ ok: false, error: 'wrong' });
}
// at most `max` of this kind of action per hour (stops floods of fake orders and uploads)
function allow(kind, max) {
  var c = CacheService.getScriptCache();
  var k = kind + '_' + Utilities.formatDate(new Date(), 'UTC', 'yyyyMMddHH');
  var n = Number(c.get(k) || 0);
  if (n >= max) return false;
  c.put(k, String(n + 1), 3700);
  return true;
}
var DENIED = '<div style="font-family:sans-serif;text-align:center;padding:40px"><h2>Access denied</h2><p>Please open the site, enter the password and try again.</p></div>';

// ---------- sheets (columns are found by header name, so you may reorder them) ----------
function getSheet(name, header) {
  var ss = SpreadsheetApp.getActiveSpreadsheet();
  var sh = ss.getSheetByName(name);
  if (!sh) {
    sh = ss.insertSheet(name);
    sh.appendRow(header);
    sh.getRange(1, 1, 1, header.length).setFontWeight('bold');
    sh.setFrozenRows(1);
  }
  return sh;
}
function colOf(sh, name) {
  var cols = Math.max(sh.getLastColumn(), 1);
  var h = sh.getRange(1, 1, 1, cols).getValues()[0];
  var i = h.indexOf(name);
  if (i >= 0) return i + 1;
  sh.getRange(1, cols + 1).setValue(name).setFontWeight('bold');
  return cols + 1;
}
function ensureCols(sh, names) { names.forEach(function (n) { colOf(sh, n); }); }
function table(sh) {
  var last = sh.getLastRow(), cols = sh.getLastColumn();
  var vals = last ? sh.getRange(1, 1, last, cols).getValues() : [[]];
  var h = vals[0].map(String);
  var rows = [];
  for (var i = 1; i < vals.length; i++) {
    if (String(vals[i][0]) === 'TOTAL') continue; // the totals row is not an order
    var o = { _row: i + 1 };
    h.forEach(function (k, j) { if (k) o[k] = vals[i][j]; });
    rows.push(o);
  }
  return { h: h, rows: rows };
}
function appendObj(sh, obj) {
  var cols = sh.getLastColumn();
  var h = sh.getRange(1, 1, 1, cols).getValues()[0];
  sh.appendRow(h.map(function (k) {
    if (!obj.hasOwnProperty(k)) return '';
    return typeof obj[k] === 'string' ? cell(obj[k]) : obj[k];
  }));
  return sh.getLastRow();
}
function setCells(sh, row, obj) {
  Object.keys(obj).forEach(function (k) { sh.getRange(row, colOf(sh, k)).setValue(obj[k]); });
}
function ordersSheet() {
  var sh = getSheet('Orders', ORDER_HEADER);
  ensureCols(sh, ['Payment', 'Paid TJS', 'Paid at', 'Files', 'Comment', 'Discount', 'Pay method', 'Receipts', 'Cash to', 'Cash note']);
  return sh;
}
function logSheet() {
  var sh = getSheet('Print Log', LOG_HEADER);
  ensureCols(sh, ['Payment', 'Paid at', 'ID']);
  return sh;
}
function dropdown(sh, row, name, list) {
  sh.getRange(row, colOf(sh, name)).setDataValidation(
    SpreadsheetApp.newDataValidation().requireValueInList(list, true).build());
}

// ---------- totals row at the end of a sheet (accounting style, recalculated automatically) ----------
function colLetter(n) {
  var s = '';
  while (n > 0) { var m = (n - 1) % 26; s = String.fromCharCode(65 + m) + s; n = Math.floor((n - 1) / 26); }
  return s;
}
function removeTotals(sh) {
  var last = sh.getLastRow();
  if (last < 2) return;
  var col = sh.getRange(1, 1, last, 1).getValues();
  for (var i = col.length - 1; i >= 1; i--) if (String(col[i][0]) === 'TOTAL') sh.deleteRow(i + 1);
}
function writeTotals(sh, kind) {
  var n = sh.getLastRow(), t = n + 1;                 // data rows are 2..n, the totals row is right after
  var c = function (name) { return sh.getRange(t, colOf(sh, name)); };
  var L = function (name) { return colLetter(colOf(sh, name)); };
  var rng = function (name) { return L(name) + '2:' + L(name) + n; };
  if (kind === 'orders') {
    c('Name').setValue('Total amount');
    if (n >= 2) {
      c('Total TJS').setFormula('=SUMIF(' + rng('Status') + ',"<>Cancelled",' + rng('Total TJS') + ')');
      c('Paid TJS').setFormula('=SUM(' + rng('Paid TJS') + ')');
      c('Payment').setFormula('="Outstanding: "&TEXT(' + L('Total TJS') + t + '-' + L('Paid TJS') + t + ',"0.00")');
    } else { c('Total TJS').setValue(0); c('Paid TJS').setValue(0); }
  } else {
    c('Work by').setValue('Total amount');
    if (n >= 2) {
      c('Total sheets').setFormula('=SUM(' + rng('Total sheets') + ')');
      c('Total TJS').setFormula('=SUM(' + rng('Total TJS') + ')');
      c('Payment').setFormula('="Unpaid: "&TEXT(SUMIF(' + rng('Payment') + ',"<>Paid",' + rng('Total TJS') + '),"0.00")');
    } else { c('Total sheets').setValue(0); c('Total TJS').setValue(0); }
  }
  sh.getRange(t, 1).setValue('TOTAL');
  sh.getRange(t, 1, 1, sh.getLastColumn()).setFontWeight('bold').setBackground('#E8EEF5');
}
function refreshTotals(sh, kind) { removeTotals(sh); writeTotals(sh, kind); }

// ---------- files attached by customers go to a Drive folder, in pieces of about 5 MB ----------
function orderFolder() {
  var it = DriveApp.getFoldersByName('Goodfield Orders');
  return it.hasNext() ? it.next() : DriveApp.createFolder('Goodfield Orders');
}
function safeName(n) { return String(n || 'file').replace(/[^\w.\- ()\u0400-\u04FF]+/g, '_').substring(0, 120); }
function upStart(b) {
  if (siteLocked() && !hasRole(b.token, 'site')) return jsonOut({ ok: false, error: 'auth' });
  var name = safeName(b.name), size = Number(b.size) || 0;
  if (BLOCKED.test(name)) return jsonOut({ ok: false, error: 'type' });
  if (b.kind === 'receipt' && (!/\.(jpe?g|png|pdf)$/i.test(name) || size > MAX_RECEIPT_MB * 1024 * 1024)) return jsonOut({ ok: false, error: 'type' });
  if (!(size > 0) || size > MAX_UPLOAD_MB * 1024 * 1024) return jsonOut({ ok: false, error: 'size' });
  if (!allow('uploads', MAX_UPLOADS_PER_HOUR)) return jsonOut({ ok: false, error: 'busy' });
  var mime = String(b.mime || 'application/octet-stream');
  var stamp = Utilities.formatDate(new Date(), Session.getScriptTimeZone(), 'yyyyMMdd-HHmmss');
  var res = UrlFetchApp.fetch('https://www.googleapis.com/upload/drive/v3/files?uploadType=resumable&fields=id', {
    method: 'post',
    contentType: 'application/json; charset=UTF-8',
    headers: { Authorization: 'Bearer ' + ScriptApp.getOAuthToken(), 'X-Upload-Content-Type': mime },
    payload: JSON.stringify({ name: stamp + '_' + name, parents: [orderFolder().getId()] }),
    muteHttpExceptions: true
  });
  var h = res.getAllHeaders(), loc = h['Location'] || h['location'];
  if (res.getResponseCode() !== 200 || !loc) return jsonOut({ ok: false, error: 'init' });
  var id = Utilities.getUuid();
  CacheService.getScriptCache().put('up_' + id, JSON.stringify({ url: loc, size: size, mime: mime }), 21600);
  return jsonOut({ ok: true, id: id });
}
function upChunk(b) {
  if (siteLocked() && !hasRole(b.token, 'site')) return jsonOut({ ok: false, error: 'auth' });
  var raw = CacheService.getScriptCache().get('up_' + b.id);
  if (!raw) return jsonOut({ ok: false, error: 'session' });
  var s = JSON.parse(raw), start = Number(b.start);
  var bytes = Utilities.base64Decode(String(b.data || ''));
  if (!(start >= 0) || !bytes.length || start + bytes.length > s.size) return jsonOut({ ok: false, error: 'range' });
  var res = UrlFetchApp.fetch(s.url, {
    method: 'put',
    contentType: s.mime,
    payload: Utilities.newBlob(bytes, s.mime),
    followRedirects: false,
    muteHttpExceptions: true,
    headers: { 'Content-Range': 'bytes ' + start + '-' + (start + bytes.length - 1) + '/' + s.size }
  });
  var code = res.getResponseCode();
  if (code === 308) return jsonOut({ ok: true, done: false });
  if (code === 200 || code === 201) {
    CacheService.getScriptCache().remove('up_' + b.id);
    return jsonOut({ ok: true, done: true, url: 'https://drive.google.com/file/d/' + JSON.parse(res.getContentText()).id + '/view' });
  }
  return jsonOut({ ok: false, error: 'put', code: code });
}
function doPost(e) {
  var body;
  try { body = JSON.parse(e.postData.contents); } catch (err) { return jsonOut({ ok: false, error: 'bad' }); }
  if (!body) return jsonOut({ ok: false, error: 'bad' });
  if (body.type === 'login') return login(body);
  if (body.type === 'up_start') return upStart(body);
  if (body.type === 'up_chunk') return upChunk(body);
  return jsonOut({ ok: false, error: 'type' });
}

// ---------- prices ----------
// one-time update of old default values: staff discount 30 -> 40, old per-copy cutting price retired
function migratePrices(sh) {
  var P = props();
  if (P.getProperty('MIG_PRICES_2')) return;
  var rows = sh.getDataRange().getValues();
  for (var i = 1; i < rows.length; i++) {
    var k = String(rows[i][0]);
    if (k === 'staff_discount_percent' && Number(String(rows[i][1]).replace(',', '.')) === 30) sh.getRange(i + 1, 2).setValue(40);
    if (k === 'cut_a5') { sh.getRange(i + 1, 1).setValue('cut_a5_old_unused'); sh.getRange(i + 1, 3).setValue('OLD per-copy price, no longer used (see cut_a5_per_sheet)'); }
  }
  P.setProperty('MIG_PRICES_2', '1');
}
function pricesJson() {
  var sh = getSheet('Prices', ['Key', 'Value', 'Description']);
  var have = {};
  sh.getDataRange().getValues().slice(1).forEach(function (r) { have[String(r[0])] = true; });
  DEFAULT_PRICES.forEach(function (d) { if (!have[d[0]]) sh.appendRow(d); });
  migratePrices(sh);
  var out = {};
  sh.getDataRange().getValues().slice(1).forEach(function (r) {
    if (r[0] === '' || String(r[0]).indexOf('contact_') === 0) return; // contact numbers are not published here
    var n = Number(String(r[1]).replace(',', '.'));
    out[String(r[0])] = isNaN(n) ? r[1] : n;
  });
  return jsonOut(out);
}

function priceNum(key, def) {
  var rows = getSheet('Prices', ['Key', 'Value', 'Description']).getDataRange().getValues().slice(1);
  for (var i = 0; i < rows.length; i++) {
    if (String(rows[i][0]) === key) {
      var n = Number(String(rows[i][1]).replace(',', '.'));
      return (isFinite(n) && n >= 0 && n <= 100) ? n : def;
    }
  }
  return def;
}

// ---------- contact buttons on the order confirmation page ----------
function contactsHtml(num, name) {
  var sh = getSheet('Prices', ['Key', 'Value', 'Description']);
  var map = {};
  sh.getDataRange().getValues().slice(1).forEach(function (r) { map[String(r[0])] = r[1]; });
  var phones = ['contact_phone_1', 'contact_phone_2', 'contact_phone_3']
    .map(function (k) { return String(map[k] || '').replace(/\D/g, ''); })
    .filter(function (d) { return d.length >= 8; });
  if (!phones.length) return '';
  var msg = encodeURIComponent('Hello! My order is #' + num + ' (' + name + ').');
  var tg = String(map['contact_telegram'] || '').replace(/^@/, '').replace(/[^A-Za-z0-9_]/g, '');
  var base = 'display:block;margin:8px 0;padding:14px;border-radius:12px;text-decoration:none;font-weight:600;color:#fff;';
  var green = base + 'background:#3F7D31;', navy = base + 'background:#1B3358;';
  var h = '<p style="margin:22px 0 6px;font-weight:600">Contact us about your order</p>';
  phones.forEach(function (d) {
    h += '<div style="margin:10px 0;padding:12px;border:1px solid #ddd;border-radius:14px">' +
      '<div style="font-weight:600;margin-bottom:6px">+' + d + '</div>' +
      '<a target="_top" rel="noopener noreferrer" style="' + green + '" href="tel:+' + d + '">Call</a>' +
      '<a target="_top" rel="noopener noreferrer" style="' + green + '" href="https://wa.me/' + d + '?text=' + msg + '">WhatsApp</a></div>';
  });
  h += '<a target="_top" rel="noopener noreferrer" style="' + navy + '" href="' + (tg ? 'https://t.me/' + tg : 'https://t.me/+' + phones[0]) + '">Telegram</a>';
  return h;
}

// ---------- payments: customer orders ----------
function ordersJson(p) {
  var wantPaid = p.filter === 'paid';
  var method = String(p.method || 'all').toLowerCase();
  var from = /^\d{4}-\d{2}-\d{2}$/.test(p.from || '') ? p.from : '', to = /^\d{4}-\d{2}-\d{2}$/.test(p.to || '') ? p.to : '';
  var left = 0, out = [], tot = { Online: 0, Cash: 0 }, cnt = { Online: 0, Cash: 0 };
  table(ordersSheet()).rows.reverse().forEach(function (o) {
    if (o['No.'] === '' || o['No.'] === undefined) return;
    var day = fmtDate(o['Received']).substring(0, 10);
    if ((from && day < from) || (to && day > to)) return;
    var total = Number(o['Total TJS']) || 0, paid = Number(o['Paid TJS']) || 0;
    var pay = String(o['Payment'] || 'Unpaid');
    var pm = String(o['Pay method'] || '');
    // totals by payment method for the chosen period (cancelled orders are not counted)
    if ((pm === 'Online' || pm === 'Cash') && String(o['Status']) !== 'Cancelled') { tot[pm] += total; cnt[pm]++; }
    if (method !== 'all' && method !== pm.toLowerCase()) return;
    var isPaid = pay === 'Paid';
    if (wantPaid !== isPaid) return;
    if (!wantPaid && String(o['Status']) === 'Cancelled') return;
    if (!wantPaid) left += Math.max(0, total - paid);
    out.push({ no: o['No.'], name: String(o['Name'] || ''), status: String(o['Status'] || ''),
      total: round2(total), paid: round2(paid), payment: pay, paidAt: fmtDate(o['Paid at']), date: day,
      method: pm, cashTo: String(o['Cash to'] || ''), cashNote: String(o['Cash note'] || ''),
      receipts: String(o['Receipts'] || '').split(/\s+/).filter(function (x) { return /^https:\/\/drive\.google\.com\//.test(x); }) });
  });
  return jsonOut({ orders: out.slice(0, 80), totalLeft: round2(left),
    onlineTotal: round2(tot.Online), cashTotal: round2(tot.Cash), onlineCount: cnt.Online, cashCount: cnt.Cash });
}

function payOrder(p) {
  var amount = Number(String(p.amount).replace(',', '.'));
  if (!(amount > 0)) return jsonOut({ ok: false, error: 'amount' });
  return withLock(function () {
    var sh = ordersSheet();
    var o = table(sh).rows.filter(function (r) { return String(r['No.']) === String(p.no); })[0];
    if (!o) return jsonOut({ ok: false, error: 'notfound' });
    var total = Number(o['Total TJS']) || 0;
    var paid = round2((Number(o['Paid TJS']) || 0) + amount);
    var full = paid >= total - 0.005;
    setCells(sh, o._row, { 'Paid TJS': paid, 'Payment': full ? 'Paid' : 'Partly paid', 'Paid at': new Date() });
    dropdown(sh, o._row, 'Payment', ORDER_PAY);
    return jsonOut({ ok: true, paid: paid, payment: full ? 'Paid' : 'Partly paid' });
  });
}

// ---------- payments: staff debts (grouped by the person in "Work by") ----------
function debtsJson() {
  return withLock(function () {
    var sh = logSheet();
    var idCol = colOf(sh, 'ID');
    var t = table(sh);
    t.rows.forEach(function (o) {
      if (!o['ID']) { o['ID'] = Utilities.getUuid().substring(0, 8); sh.getRange(o._row, idCol).setValue(o['ID']); }
    });
    var people = {}, totalUnpaid = 0;
    t.rows.forEach(function (o) {
      if (String(o['Payment']) === 'Paid') return;
      var who = String(o['Work by'] || '').trim();
      if (!who) return;
      var key = who.toLowerCase();
      var P = people[key] = people[key] || { name: who, key: key, unpaid: 0, months: {} };
      var m = monthOf(o['Date'] || o['Saved at']);
      var M = P.months[m] = P.months[m] || { month: m, unpaid: 0, count: 0, records: [] };
      var tot = Number(o['Total TJS']) || 0;
      P.unpaid += tot; M.unpaid += tot; M.count += 1; totalUnpaid += tot;
      M.records.push({ id: o['ID'], date: fmtDate(o['Date']), forwho: String(o['For'] || ''), total: round2(tot) });
    });
    var list = Object.keys(people).sort().map(function (k) {
      var P = people[k];
      var months = Object.keys(P.months).sort().reverse().map(function (m) {
        var M = P.months[m]; M.unpaid = round2(M.unpaid); return M;
      });
      return { name: P.name, key: P.key, unpaid: round2(P.unpaid), months: months };
    });
    return jsonOut({ people: list, totalUnpaid: round2(totalUnpaid) });
  });
}

function payMonth(p) {
  return withLock(function () {
    var sh = logSheet();
    var key = String(p.who || '').toLowerCase();
    var n = 0, sum = 0;
    table(sh).rows.forEach(function (o) {
      if (String(o['Payment']) === 'Paid') return;
      if (String(o['Work by'] || '').trim().toLowerCase() !== key) return;
      if (monthOf(o['Date'] || o['Saved at']) !== String(p.month)) return;
      setCells(sh, o._row, { 'Payment': 'Paid', 'Paid at': new Date() });
      n += 1; sum += Number(o['Total TJS']) || 0;
    });
    return jsonOut({ ok: n > 0, count: n, total: round2(sum) });
  });
}

function payRecord(p) {
  return withLock(function () {
    var sh = logSheet();
    var o = table(sh).rows.filter(function (r) { return String(r['ID']) === String(p.id); })[0];
    if (!o) return jsonOut({ ok: false, error: 'notfound' });
    setCells(sh, o._row, { 'Payment': 'Paid', 'Paid at': new Date() });
    return jsonOut({ ok: true });
  });
}

// ---------- monthly report page (staff only) ----------
function reportPage(p) {
  if (!hasRole(p.token, 'staff')) return HtmlService.createHtmlOutput(DENIED);
  var data = {};
  table(logSheet()).rows.forEach(function (o) {
    var month = monthOf(o['Date'] || o['Saved at']);
    var who = String(o['Work by'] || '?');
    data[month] = data[month] || {};
    var x = data[month][who] = data[month][who] || { n: 0, sheets: 0, tjs: 0, unpaid: 0 };
    var tot = Number(o['Total TJS']) || 0;
    x.n += 1; x.sheets += Number(o['Total sheets']) || 0; x.tjs += tot;
    if (String(o['Payment']) !== 'Paid') x.unpaid += tot;
  });
  var html = '<div style="font-family:sans-serif;max-width:680px;margin:0 auto;padding:20px"><h2>Staff print report</h2>';
  var months = Object.keys(data).sort().reverse();
  if (!months.length) html += '<p>No records yet.</p>';
  months.forEach(function (m) {
    html += '<h3>' + esc(m) + '</h3><table style="width:100%;border-collapse:collapse">' +
      '<tr style="text-align:left;border-bottom:2px solid #ccc"><th>Name</th><th>Records</th><th>Sheets</th><th>TJS</th><th>Unpaid</th></tr>';
    var tn = 0, ts = 0, tt = 0, tu = 0;
    Object.keys(data[m]).sort().forEach(function (w) {
      var x = data[m][w]; tn += x.n; ts += x.sheets; tt += x.tjs; tu += x.unpaid;
      html += '<tr style="border-bottom:1px solid #eee"><td>' + esc(w) + '</td><td>' + x.n + '</td><td>' + x.sheets +
        '</td><td>' + x.tjs.toFixed(2) + '</td><td>' + x.unpaid.toFixed(2) + '</td></tr>';
    });
    html += '<tr style="font-weight:bold"><td>Total</td><td>' + tn + '</td><td>' + ts + '</td><td>' + tt.toFixed(2) +
      '</td><td>' + tu.toFixed(2) + '</td></tr></table>';
  });
  return page(html + '</div>');
}

// ---------- entry point ----------
function doGet(e) {
  var p = (e && e.parameter) || {};
  if (p.type === 'prices') return pricesJson();
  if (p.type === 'lockinfo') return jsonOut({ locked: siteLocked(), valid: hasRole(p.token, 'site') });
  if (p.type === 'report') return reportPage(p);

  var admin = { orders: ordersJson, debts: debtsJson, pay_order: payOrder, pay_month: payMonth, pay_record: payRecord };
  if (admin[p.type]) {
    if (!hasRole(p.token, 'staff')) return jsonOut({ error: 'auth' });
    return admin[p.type](p);
  }

  if (!p.name) return HtmlService.createHtmlOutput('No data.');
  var now = new Date();

  // Staff print log (needs a staff login)
  if (p.type === 'log') {
    if (!hasRole(p.token, 'staff')) return HtmlService.createHtmlOutput(DENIED);
    withLock(function () {
      var lsh = logSheet();
      removeTotals(lsh);
      var lrow = appendObj(lsh, {
        'Saved at': now, 'Work by': clean(p.name), 'Date': clean(p.date), 'For': clean(p.forwho),
        'Discount': clean(p.discount), 'Binding': clean(p.binding), 'Printing': cleanLong(p.printing),
        'Pages per copy': clean(p.pages), 'Copies': clean(p.copies), 'Total sheets': Number(p.sheets) || 0,
        'Total TJS': Number(p.total) || 0, 'Payment': 'Unpaid', 'Paid at': '', 'ID': Utilities.getUuid().substring(0, 8)
      });
      dropdown(lsh, lrow, 'Payment', ['Unpaid', 'Paid']);
      writeTotals(lsh, 'log');
    });
    return HtmlService.createHtmlOutput(
      '<div style="font-family:sans-serif;text-align:center;padding:40px"><h2>Print log saved.</h2></div>');
  }

  // Customer order (needs the site password when the site is locked)
  if (siteLocked() && !hasRole(p.token, 'site')) return HtmlService.createHtmlOutput(DENIED);
  // Staff order (left with the owner to print): only with a valid staff token; the percent comes from the Prices sheet
  var staffOrder = false, staffPct = 0;
  if (p.staffdisc) {
    if (!hasRole(p.token, 'staff')) return HtmlService.createHtmlOutput(DENIED);
    staffOrder = true; staffPct = priceNum('staff_order_discount_percent', 15);
  }
  // Payment method: Online needs receipt links made by our own uploads, Cash needs who received the money and a note
  var payMethod = String(p.paymethod || ''), receipts = [], cashTo = '', cashNote = '';
  var BADPAY = function (m) { return HtmlService.createHtmlOutput('<div style="font-family:sans-serif;text-align:center;padding:40px"><h2>Order not sent</h2><p>' + m + '</p></div>'); };
  if (payMethod) {
    if (payMethod === 'Online') {
      receipts = String(p.receipts || '').split('|').map(function (x) { return String(x).trim(); })
        .filter(function (x) { return /^https:\/\/drive\.google\.com\/file\/d\/[\w-]+\/view$/.test(x); }).slice(0, 5);
      if (!receipts.length) return BADPAY('Please attach the payment receipt.');
    } else if (payMethod === 'Cash') {
      cashTo = clean(p.cashto); cashNote = cleanComment(p.cashnote);
      if (!cashTo || !cashNote) return BADPAY('Please say who received the money and describe the handover.');
    } else return BADPAY('Please choose a payment method.');
  }
  if (!allow('orders', MAX_ORDERS_PER_HOUR)) {
    return HtmlService.createHtmlOutput('<div style="font-family:sans-serif;text-align:center;padding:40px"><h2>Too many orders right now</h2><p>Please try again later.</p></div>');
  }
  var no = withLock(function () {
    var sh = ordersSheet();
    removeTotals(sh);
    var max = 0;
    table(sh).rows.forEach(function (o) { var n = Number(o['No.']); if (n > max) max = n; });
    var row = appendObj(sh, {
      'No.': max + 1, 'Received': now, 'Status': STATUSES[0], 'Name': clean(p.name),
      'Phone (WhatsApp/Telegram)': clean(p.contact), 'Deadline': clean(p.date), 'Binding': clean(p.binding),
      'Printing': cleanLong(p.printing), 'Pages per copy': clean(p.pages), 'Copies': clean(p.copies),
      'Total TJS': Number(p.total) || 0, 'Payment': 'Unpaid', 'Paid TJS': 0, 'Paid at': '',
      'Files': cleanLong(p.files).split('|').join('\n'), 'Comment': cleanComment(p.comment),
      'Discount': staffOrder ? staffPct + '% (staff order)' : '',
      'Pay method': payMethod, 'Receipts': receipts.join('\n'), 'Cash to': cashTo, 'Cash note': cashNote
    });
    dropdown(sh, row, 'Status', STATUSES);
    dropdown(sh, row, 'Payment', ORDER_PAY);
    writeTotals(sh, 'orders');
    return max + 1;
  });
  var num = ('000' + no).slice(-4);

  var body = 'New book printing order #' + num + '\n' +
    'Name: ' + clean(p.name) + '\n' +
    'Phone (WhatsApp/Telegram): ' + clean(p.contact) + '\n' +
    'Deadline: ' + clean(p.date) + '\n' +
    'Binding: ' + clean(p.binding) + '\n' +
    'Parts / printing:\n  ' + cleanLong(p.printing).split('; ').join('\n  ') + '\n' +
    'Pages per copy: ' + clean(p.pages) + '\n' +
    'Number of copies: ' + clean(p.copies) + '\n' +
    'Total sheets: ' + clean(p.sheets) + '\n' +
    (payMethod ? 'Payment method: ' + payMethod + '\n' : '') +
    (receipts.length ? 'Payment receipts:\n  ' + receipts.join('\n  ') + '\n' : '') +
    (payMethod === 'Cash' ? 'Cash received by: ' + cashTo + '\nCash handover: ' + cashNote + '\n' : '') +
    (staffOrder ? 'STAFF ORDER - discount: ' + staffPct + '%\n' : '') +
    (p.comment ? 'Comment: ' + cleanComment(p.comment) + '\n' : '') +
    (p.files ? 'Files:\n  ' + cleanLong(p.files).split('|').join('\n  ') + '\n' : '') +
    'Total: ' + clean(p.total) + ' TJS (unpaid)';
  MailApp.sendEmail(OWNER_EMAIL, 'New order #' + num + ': ' + clean(p.name), body);

  return page('<div style="font-family:sans-serif;max-width:420px;margin:0 auto;padding:30px 20px;text-align:center">' +
    '<h2>Order received. Thank you!</h2><p>Your order number: <b>#' + num + '</b></p>' +
    '<p>We will contact you soon.</p>' + contactsHtml(num, clean(p.name)) + '</div>');
}

// Run once from the editor: creates the Prices, Orders and Print Log tabs and the security key
function setup() {
  pricesJson();
  withLock(function () {
    refreshTotals(ordersSheet(), 'orders');
    refreshTotals(logSheet(), 'log');
  });
  secretKey();               // creates the secret used to sign logins
  orderFolder();             // creates the "Goodfield Orders" Drive folder and asks for Drive permission
  ScriptApp.getOAuthToken(); // also lets the script upload large files to Drive
}

// Optional test: sends a sample order to your email
function testOrder() {
  doGet({ parameter: {
    type: 'order', name: 'Test Client', contact: '+992 501810696', date: '2026-12-01', binding: 'Glue',
    printing: 'Cover: 1 p, Colour, Single-sided, Card stock; Inside: 60 p, B&W, Double-sided, Paper',
    pages: '61', copies: '50', sheets: '1550', total: '2670.00', token: makeToken('staff', 1)
  }});
}
