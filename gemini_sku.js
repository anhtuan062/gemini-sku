/*
 * gemini_sku.js
 * Doi SKU Google One / Gemini trong body, VA che do DO (sniff) de tim SKU that.
 * Chay tren Shadowrocket / Surge / Loon / Quantumult X (script-response-body)
 * va Proxypin neu no ho tro API kieu Surge ($request / $response / $done).
 *
 * ============ CACH DUNG ============
 * 1) DO truoc:  dat SNIFF: true, REWRITE: false  -> no chi bao SKU no thay, khong sua gi.
 *    Mo trang mua hang, bam mua 1 lan -> no hien thong bao "SKU MOI: xxx".
 *    (Khong thay thong bao thi xem log / console cua app proxy.)
 * 2) Dan chuoi that vao MAP o duoi, roi dat lai SNIFF: false, REWRITE: true.
 * ============ LUU Y ============
 * Chuoi goc phai la chuoi THAT bat duoc, khong doan. Doan sai = khong an.
 */

var CONFIG = {
  REWRITE: true,        // doi SKU theo MAP
  SNIFF: false,         // do SKU that (dat true khi dang mo)
  NOTIFY: true,         // hien thong bao khi do duoc SKU moi hoac doi thanh cong (tat neu thay phien)
  SNIFF_ALL_HOSTS: false, // true = do ca host khong phai Google/Apple
  HOSTS: [
    "google.com",
    "googleapis.com",
    "gstatic.com",
    "googleusercontent.com",
    "googleapis.cn",
    "android.com",
    "apple.com"
  ]
};

// ============ SUA O DAY ============
// Chon 1 trong 2 kieu doi (bo comment nhom muon dung, comment nhom con lai).
var MAP = [
  // --- Kieu B: doi sang goi 3 thang 99p (DANG BAT) ---
  ["g1.ios.ai.2tb.m.ip_1mo_90p.acq", "com.google.gemini.2tb.ai.m.3month_ip_99p"],
  ["g1.ios.ai.2tb.m.ip_1mo_90p", "com.google.gemini.2tb.ai.m.3month_ip_99p"],
  ["g1.ios.ai.2tb.m.ip_3mo_75p.acq", "com.google.gemini.2tb.ai.m.3month_ip_99p"],
  ["g1.ios.ai.2tb.m.1month_ip_90p.acq", "com.google.gemini.2tb.ai.m.3month_ip_99p"],
  ["g1.ios.2tb.ai.m", "com.google.gemini.2tb.ai.m.3month_ip_99p"],
  ["com.google.gemini.2tb.ai.m.1month_ip_99p", "com.google.gemini.2tb.ai.m.3month_ip_99p"],
  ["com.google.gemini.2tb.ai.m.1month_ip_90p", "com.google.gemini.2tb.ai.m.3month_ip_99p"]
  // Neu nut Pro khong bat bang thanh toan, co the bo // dong duoi de goi qua nut Ultra 20TB (cach PR #8):
  // ,["g1.ios.20tb.m.v2", "com.google.gemini.2tb.ai.m.3month_ip_99p"]

  // --- Kieu A: doi sang goi "_eft" (dang tat) ---
  // ,["g1.ios.ai.2tb.m.ip_1mo_90p.acq", "g1.ios.2tb.ai.m.1month_eft"]
  // ,["g1.ios.ai.2tb.m.ip_1mo_90p", "g1.ios.2tb.ai.m.1month_eft"]
  // ,["g1.ios.ai.2tb.m.ip_3mo_75p.acq", "g1.ios.2tb.ai.m.1month_eft"]
  // ,["g1.ios.ai.2tb.m.1month_ip_90p.acq", "g1.ios.2tb.ai.m.1month_eft"]
  // ,["g1.ios.ai.2tb.m.1month_ip_90p", "g1.ios.2tb.ai.m.1month_eft"]
  // ,["g1.ios.2tb.ai.m", "g1.ios.2tb.ai.m.1month_eft"]
];

// Regex nhan dien chuoi giong productId (dung cho che do DO)
var SKU_REGEX = [
  /g1\.(?:ios|android|web|pc)\.[A-Za-z0-9_.\-]{4,}/g,
  /com\.google\.[A-Za-z0-9_.\-]{4,}/g,
  /com\.android\.vending\.[A-Za-z0-9_.\-]{4,}/g,
  /[A-Za-z0-9][A-Za-z0-9_.\-]{4,}_(?:ip_\d+p|eft)(?:\.(?:acq|buy|sub|base))?/g
];

// Bien dich bang MAP thanh 1 regex duy nhat (thay 1 luot, khop tron SKU, khong bi thay lap)
var MAP_TABLE = Object.create(null);
var MAP_RE = (function () {
  var keys = [];
  for (var i = 0; i < MAP.length; i++) {
    var from = MAP[i] && MAP[i][0];
    var to = MAP[i] && MAP[i][1];
    if (from && typeof from === "string" && typeof to === "string" && !Object.prototype.hasOwnProperty.call(MAP_TABLE, from)) {
      MAP_TABLE[from] = to;
      keys.push(from);
    }
  }
  if (!keys.length) return null;
  keys.sort(function (a, b) { return b.length - a.length; });
  var escaped = keys.map(function (k) {
    return k.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  });
  return new RegExp("(^|[^A-Za-z0-9._-])(" + escaped.join("|") + ")(?![A-Za-z0-9._-])", "g");
})();

// Thay chuoi trong 1 string (khop nguyen SKU, khong thay chong cheo), tra ve [chuoi_moi, so_lan]
function subStr(s, matched) {
  if (!MAP_RE || typeof s !== "string" || !s) return [s, 0];
  var hits = 0;
  MAP_RE.lastIndex = 0;
  var out = s.replace(MAP_RE, function (match, prefix, sku) {
    hits += 1;
    if (matched) matched[sku] = (matched[sku] || 0) + 1;
    return prefix + MAP_TABLE[sku];
  });
  return [out, hits];
}

function formatMatched(matched) {
  var lines = [];
  for (var sku in matched) {
    if (Object.prototype.hasOwnProperty.call(matched, sku)) {
      lines.push(sku + " (x" + matched[sku] + ") -> " + MAP_TABLE[sku]);
    }
  }
  return lines.join("\n");
}

// Duyet de quy JSON 1 luot: thay trong value va key, dong thoi dem so lan khop
function walk(node, state) {
  if (Array.isArray(node)) {
    var arr = new Array(node.length);
    for (var i = 0; i < node.length; i++) arr[i] = walk(node[i], state);
    return arr;
  }
  if (node && typeof node === "object") {
    var o = {};
    for (var k in node) {
      if (!Object.prototype.hasOwnProperty.call(node, k)) continue;
      var nk = subStr(k, state.matched);
      state.hits += nk[1];
      o[nk[0]] = walk(node[k], state);
    }
    return o;
  }
  if (typeof node === "string") {
    var ns = subStr(node, state.matched);
    state.hits += ns[1];
    return ns[0];
  }
  return node;
}

// ================== CHE DO DO (SNIFF) ==================
function hostOk(url) {
  if (CONFIG.SNIFF_ALL_HOSTS) return true;
  var u = (url || "").toLowerCase();
  for (var i = 0; i < CONFIG.HOSTS.length; i++) {
    if (u.indexOf(CONFIG.HOSTS[i]) !== -1) return true;
  }
  return false;
}

function findSkus(text) {
  var found = [], seen = {};
  for (var i = 0; i < SKU_REGEX.length; i++) {
    var re = SKU_REGEX[i];
    re.lastIndex = 0;
    var m;
    while ((m = re.exec(text)) !== null) {
      var s = m[0].replace(/[.,;"'\\]+$/, "");
      if (s.length >= 8 && !seen[s]) {
        seen[s] = 1;
        found.push(s);
      }
    }
  }
  return found;
}

function storeGet(key) {
  try {
    if (typeof $persistentStore !== "undefined" && $persistentStore) {
      return $persistentStore.read(key) || "";
    }
  } catch (e) {}
  return "";
}

function storeSet(key, val) {
  try {
    if (typeof $persistentStore !== "undefined" && $persistentStore) {
      $persistentStore.write(val, key);
    }
  } catch (e) {}
}

function notify(title, sub, body) {
  if (!CONFIG.NOTIFY) return;
  try {
    if (typeof $notification !== "undefined" && $notification && typeof $notification.post === "function") {
      $notification.post(title, sub, body);
      return;
    }
    if (typeof $notify !== "undefined") {
      $notify(title, sub, body);
      return;
    }
  } catch (e) {}
  console.log("[gemini_sku] " + title + " | " + sub + " | " + body);
}

function sniff(url, body) {
  if (!hostOk(url)) return;
  if (typeof body !== "string") return;

  var cands = findSkus(body);
  if (!cands.length) return;

  var raw = storeGet("gemini_sku_seen");
  var seen = {};
  if (raw) {
    try {
      var arr = JSON.parse(raw);
      for (var i = 0; i < arr.length; i++) seen[arr[i]] = 1;
    } catch (e) {}
  }

  var isNew = [];
  for (var j = 0; j < cands.length; j++) {
    if (!seen[cands[j]]) {
      seen[cands[j]] = 1;
      isNew.push(cands[j]);
    }
  }

  if (isNew.length) {
    var keys = [];
    for (var k in seen) {
      if (Object.prototype.hasOwnProperty.call(seen, k)) keys.push(k);
    }
    // giu toi da 300 muc cho nhe
    if (keys.length > 300) keys = keys.slice(keys.length - 300);
    storeSet("gemini_sku_seen", JSON.stringify(keys));

    for (var n = 0; n < isNew.length; n++) {
      console.log("[gemini_sku][sniff] SKU MOI: " + isNew[n] + "  <- " + url);
    }
    notify(
      "SKU mới: " + isNew[0],
      isNew.length + " SKU mới",
      isNew.join("\n") + "\n\n(dán vào MAP trong gemini_sku.js)"
    );
  } else {
    console.log("[gemini_sku][sniff] " + cands.length + " SKU (da thay truoc do) <- " + url);
  }
}

// ============================ MAIN ============================
(function () {
  var isResp = typeof $response !== "undefined" && $response !== null;
  var msg = isResp ? $response : $request;
  var body = msg && msg.body ? msg.body : null;
  var url = "";
  try {
    if (msg && msg.url) url = msg.url;
    else if (typeof $request !== "undefined" && $request && $request.url) url = $request.url;
  } catch (e) {}

  if (typeof body !== "string" || !body) {
    $done({});
    return;
  }

  // che do DO: chi bao, khong sua gi
  if (CONFIG.SNIFF) {
    try {
      sniff(url, body);
    } catch (e) {
      console.log("[gemini_sku][sniff] loi: " + e);
    }
    $done({});
    return;
  }

  if (!CONFIG.REWRITE) {
    $done({});
    return;
  }

  // 1) thu JSON truoc (an toan, khong lam hong protobuf)
  try {
    var obj = JSON.parse(body);
    if (obj !== null && typeof obj === "object") {
      var state = { hits: 0, matched: {} };
      var walked = walk(obj, state);
      if (state.hits > 0) {
        var nb = JSON.stringify(walked);
        var detail = formatMatched(state.matched);
        console.log("[gemini_sku] JSON: " + state.hits + " thay the <- " + url + "\n" + detail);
        notify("Gemini SKU đã đổi", state.hits + " lượt (JSON)", detail || url || "one.google.com");
        $done({ body: nb });
        return;
      }
      console.log("[gemini_sku] JSON nhung khong khop MAP nao");
      $done({});
      return;
    }
  } catch (e) {
    // khong phai JSON -> xuong duoi
  }

  // 2) raw string replace
  var rawMatched = {};
  var r = subStr(body, rawMatched);
  if (r[1] > 0) {
    var rawDetail = formatMatched(rawMatched);
    console.log("[gemini_sku] raw: " + r[1] + " thay the <- " + url + "\n" + rawDetail);
    notify("Gemini SKU đã đổi", r[1] + " lượt (raw)", rawDetail || url || "one.google.com");
    $done({ body: r[0] });
  } else {
    $done({});
  }
})();
