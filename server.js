// server.js (REVISI - URL lebih rapi + hardening LAN)
//
// Install:
//   npm i express express-session multer helmet express-rate-limit adhan
//
// Jalankan:
//   SESSION_SECRET="isi-random-panjang-sekali" node server.js
//   (Windows PowerShell) $env:SESSION_SECRET="isi-random-panjang-sekali"; node server.js
//
// Buka (lebih rapi, tanpa .html):
// - TV:     http://IP-SERVER:3000/display
// - Admin:  http://IP-SERVER:3000/admin   (login dulu)
//
// Login default (WAJIB ubah!):
//   ADMIN_USER=admin
//   ADMIN_PASS=admin
//
// Catatan keamanan:
// - Kalau dipakai di internet, WAJIB pakai HTTPS (reverse proxy seperti Nginx/Caddy).
// - Ini cocok untuk jaringan lokal (LAN) untuk akses pengaturan dari HP/Laptop.
// - Untuk durability: settings.json ditulis atomic + backup settings.bak.json

const express = require("express");
const session = require("express-session");
const fs = require("fs");
const path = require("path");
const multer = require("multer");
const https = require("https");

let helmet = null;
try { helmet = require("helmet"); } catch (e) { helmet = null; }

let rateLimit = null;
try { rateLimit = require("express-rate-limit"); } catch (e) { rateLimit = null; }

let adhan = null;
try {
  adhan = require("adhan");
} catch (e) {
  adhan = null;
}

const app = express();
const publicDir = path.join(__dirname, "public");

// Uploads (untuk background video/image yang diupload dari settings)
const uploadsDir = path.join(publicDir, "uploads");
try { fs.mkdirSync(uploadsDir, { recursive: true }); } catch (e) {}

// Helper: hanya izinkan path /uploads/<filename>
function isSafeUploadUrl(u) {
  if (typeof u !== "string") return false;
  if (!u.startsWith("/uploads/")) return false;
  const name = u.slice("/uploads/".length);
  if (!name || name.includes("/") || name.includes("\\") || name.includes("..")) return false;
  if (!/^[a-z0-9_\-.]+$/i.test(name)) return false;
  return true;
}

const IMG_EXT = new Set([".jpg", ".jpeg", ".png", ".webp", ".gif"]);
const VID_EXT = new Set([".mp4", ".webm", ".ogg"]);

function uploadExtFromUrl(u) {
  if (typeof u !== "string") return "";
  if (!u.startsWith("/uploads/")) return "";
  const name = u.slice("/uploads/".length);
  return path.extname(name || "").toLowerCase();
}

function isSafeUploadUrlKind(u, kind) {
  if (!isSafeUploadUrl(u)) return false;
  const ext = uploadExtFromUrl(u);
  if (kind === "image") return IMG_EXT.has(ext);
  if (kind === "video") return VID_EXT.has(ext);
  return false;
}

function uploadPathFromUrl(u) {
  if (!isSafeUploadUrl(u)) return null;
  return path.join(uploadsDir, u.slice("/uploads/".length));
}

const uploadVideo = multer({
  storage: multer.diskStorage({
    destination: (req, file, cb) => cb(null, uploadsDir),
    filename: (req, file, cb) => {
      const orig = (file.originalname || "video").toLowerCase();
      const ext = path.extname(orig) || ".mp4";
      const safeExt = [".mp4", ".webm", ".ogg"].includes(ext) ? ext : ".mp4";
      const name = `bg_${Date.now()}_${Math.random().toString(16).slice(2)}${safeExt}`;
      cb(null, name);
    }
  }),
  limits: { fileSize: 200 * 1024 * 1024 },
  fileFilter: (req, file, cb) => {
    const okMime = ["video/mp4", "video/webm", "video/ogg"].includes((file.mimetype || "").toLowerCase());
    const ext = path.extname((file.originalname || "").toLowerCase());
    const okExt = [".mp4", ".webm", ".ogg"].includes(ext);
    if (okMime || okExt) return cb(null, true);
    cb(new Error("invalid_video_type"));
  }
});

const uploadImage = multer({
  storage: multer.diskStorage({
    destination: (req, file, cb) => cb(null, uploadsDir),
    filename: (req, file, cb) => {
      const orig = (file.originalname || "image").toLowerCase();
      const ext = path.extname(orig) || ".jpg";
      const safeExt = [".jpg", ".jpeg", ".png", ".webp", ".gif"].includes(ext) ? ext : ".jpg";
      const name = `bg_${Date.now()}_${Math.random().toString(16).slice(2)}${safeExt}`;
      cb(null, name);
    },
  }),
  limits: { fileSize: 20 * 1024 * 1024 },
  fileFilter: (req, file, cb) => {
    const mt = (file.mimetype || "").toLowerCase();
    const okMime = mt.startsWith("image/");
    const ext = path.extname((file.originalname || "").toLowerCase());
    const okExt = [".jpg", ".jpeg", ".png", ".webp", ".gif"].includes(ext);
    if (okMime || okExt) return cb(null, true);
    cb(new Error("invalid_image_type"));
  },
});

// Upload untuk SLIDE (gambar/video) - dipisah supaya nama file tidak tercampur dengan background
const uploadSlideVideo = multer({
  storage: multer.diskStorage({
    destination: (req, file, cb) => cb(null, uploadsDir),
    filename: (req, file, cb) => {
      const orig = (file.originalname || "video").toLowerCase();
      const ext = path.extname(orig) || ".mp4";
      const safeExt = [".mp4", ".webm", ".ogg"].includes(ext) ? ext : ".mp4";
      const name = `slidevid_${Date.now()}_${Math.random().toString(16).slice(2)}${safeExt}`;
      cb(null, name);
    },
  }),
  limits: { fileSize: 200 * 1024 * 1024 },
  fileFilter: (req, file, cb) => {
    const okMime = ["video/mp4", "video/webm", "video/ogg"].includes((file.mimetype || "").toLowerCase());
    const ext = path.extname((file.originalname || "").toLowerCase());
    const okExt = [".mp4", ".webm", ".ogg"].includes(ext);
    if (okMime || okExt) return cb(null, true);
    cb(new Error("invalid_video_type"));
  },
});

const uploadSlideImage = multer({
  storage: multer.diskStorage({
    destination: (req, file, cb) => cb(null, uploadsDir),
    filename: (req, file, cb) => {
      const orig = (file.originalname || "image").toLowerCase();
      const ext = path.extname(orig) || ".jpg";
      const safeExt = [".jpg", ".jpeg", ".png", ".webp", ".gif"].includes(ext) ? ext : ".jpg";
      const name = `slideimg_${Date.now()}_${Math.random().toString(16).slice(2)}${safeExt}`;
      cb(null, name);
    },
  }),
  limits: { fileSize: 20 * 1024 * 1024 },
  fileFilter: (req, file, cb) => {
    const mt = (file.mimetype || "").toLowerCase();
    const okMime = mt.startsWith("image/");
    const ext = path.extname((file.originalname || "").toLowerCase());
    const okExt = [".jpg", ".jpeg", ".png", ".webp", ".gif"].includes(ext);
    if (okMime || okExt) return cb(null, true);
    cb(new Error("invalid_image_type"));
  },
});


// Upload untuk AUDIO MP3 (Adzan / Tilawah)
const AUDIO_EXT = new Set([".mp3"]);
const uploadAudioMp3 = multer({
  storage: multer.diskStorage({
    destination: (req, file, cb) => cb(null, uploadsDir),
    filename: (req, file, cb) => {
      const kind = String((req.query && req.query.kind) || "").toLowerCase();
      const safeKind = (kind === "tilawah") ? "tilawah" : "adzan";
      const orig = (file.originalname || "audio").toLowerCase();
      const ext = path.extname(orig) || ".mp3";
      const safeExt = AUDIO_EXT.has(ext) ? ext : ".mp3";
      const name = `audio_${safeKind}_${Date.now()}_${Math.random().toString(16).slice(2)}${safeExt}`;
      cb(null, name);
    },
  }),
  limits: { fileSize: 200 * 1024 * 1024 },
  fileFilter: (req, file, cb) => {
    const mt = (file.mimetype || "").toLowerCase();
    const ext = path.extname((file.originalname || "").toLowerCase());
    const okMime = (mt === "audio/mpeg") || (mt === "audio/mp3") || (mt === "audio/mpeg3") || (mt === "audio/x-mpeg-3") || (mt === "audio/x-mp3") || (mt === "audio/mpg") || (mt === "audio/x-mpg");
    const okExt = AUDIO_EXT.has(ext);
    if (okMime || okExt) return cb(null, true);
    cb(new Error("invalid_audio_type"));
  },
});


// Helper limit bytes untuk pesan error upload (dipakai di error handler)
const UPLOAD_MAX_BYTES = {
  "/api/upload/video": 200 * 1024 * 1024,
  "/api/upload/slide-video": 200 * 1024 * 1024,
  "/api/upload/image": 20 * 1024 * 1024,
  "/api/upload/slide-image": 20 * 1024 * 1024,
  "/api/audio/upload": 200 * 1024 * 1024,
};

function getUploadMaxBytes(reqPath){
  return UPLOAD_MAX_BYTES[reqPath] || null;
}

app.use(express.json({ limit: "25mb" }));

// Helmet (opsional tapi recommended)
if (helmet) {
  app.use(helmet({
    contentSecurityPolicy: false, // karena kita punya inline style/script di HTML statis
  }));
}

// Rate limit (opsional tapi recommended)
if (rateLimit) {
  const limiter = rateLimit({
    windowMs: 60 * 1000,
    max: 120,
    standardHeaders: true,
    legacyHeaders: false,
  });
  app.use("/api", limiter);
}

app.use(
  session({
    name: "sholat_sid",
    secret: process.env.SESSION_SECRET || "ganti-session-secret-anda",
    resave: false,
    saveUninitialized: false,
    cookie: {
      httpOnly: true,
      sameSite: "lax",
      // secure: true, // aktifkan kalau sudah HTTPS
      maxAge: 1000 * 60 * 60 * 8,
    },
  })
);

const ADMIN_USER = process.env.ADMIN_USER || "admin";
const ADMIN_PASS = process.env.ADMIN_PASS || "admin";

const AUTH_FILE = path.join(__dirname, "auth.json");

function readAuth() {
  try {
    if (!fs.existsSync(AUTH_FILE)) {
      const init = { username: ADMIN_USER, password: ADMIN_PASS, updatedAt: Date.now() };
      fs.writeFileSync(AUTH_FILE, JSON.stringify(init, null, 2), "utf8");
      return init;
    }
    const raw = fs.readFileSync(AUTH_FILE, "utf8");
    const a = JSON.parse(raw || "{}");
    return {
      username: (typeof a.username === "string" && a.username.trim()) ? a.username.trim() : ADMIN_USER,
      password: (typeof a.password === "string" && a.password) ? String(a.password) : ADMIN_PASS,
      updatedAt: Number(a.updatedAt || 0) || 0,
    };
  } catch (e) {
    return { username: ADMIN_USER, password: ADMIN_PASS, updatedAt: 0 };
  }
}

function writeAuth(username, password) {
  const out = { username, password, updatedAt: Date.now() };
  fs.writeFileSync(AUTH_FILE, JSON.stringify(out, null, 2), "utf8");
  return out;
}

function requireAuth(req, res, next) {
  if (req.session && req.session.user) return next();
  const accept = (req.headers["accept"] || "").toLowerCase();
  if (accept.includes("text/html")) return res.redirect("/login");
  return res.status(401).json({ ok: false, error: "unauthorized" });
}

/* =========================
   SETTINGS STORAGE
========================= */
const SETTINGS_FILE = path.join(__dirname, "settings.json");
const SETTINGS_BAK_FILE = path.join(__dirname, "settings.bak.json");

function safeReadJsonFile(filePath) {
  try {
    if (!fs.existsSync(filePath)) return null;
    const raw = fs.readFileSync(filePath, "utf8");
    const obj = JSON.parse(raw);
    return obj && typeof obj === "object" ? obj : null;
  } catch (e) {
    return null;
  }
}

function atomicWriteJsonFile(filePath, obj) {
  // Tulis ke file temporary dulu, lalu rename -> atomic (lebih tahan mati lampu)
  const dir = path.dirname(filePath);
  const base = path.basename(filePath);
  const tmp = path.join(dir, `${base}.tmp_${Date.now()}_${Math.random().toString(16).slice(2)}`);

  const data = JSON.stringify(obj, null, 2);

  fs.writeFileSync(tmp, data, "utf8");

  // flush file (best effort)
  try {
    const fd = fs.openSync(tmp, "r");
    try { fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
  } catch (e) {}

  // rename temp -> final
  fs.renameSync(tmp, filePath);

  // flush directory metadata (best effort)
  try {
    const dfd = fs.openSync(dir, "r");
    try { fs.fsyncSync(dfd); } finally { fs.closeSync(dfd); }
  } catch (e) {}
}

function backupSettingsIfAny() {
  try {
    if (!fs.existsSync(SETTINGS_FILE)) return;
    fs.copyFileSync(SETTINGS_FILE, SETTINGS_BAK_FILE);

    // flush backup (best effort)
    try {
      const fd = fs.openSync(SETTINGS_BAK_FILE, "r");
      try { fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
    } catch (e) {}
  } catch (e) {
    // backup gagal? jangan bikin save ikut gagal
  }
}

const SLIDE_IDS = [
  "mutePhone",
  "announcement",
  "imageSlide",
  "videoSlide",
  "event",
  "clock",
  "donationCampaign",
];

const PRAYER_DEFAULTS = [
  { key: "imsak", name: "IMSAK", time: "04:16", iq: null },
  { key: "subuh", name: "SUBUH", time: "04:26", iq: "04:27" },
  { key: "syuruq", name: "SYURUQ", time: "05:50", iq: null },
  { key: "dzuhur", name: "DZUHUR", time: "12:03", iq: "12:10" },
  { key: "ashar", name: "ASHAR", time: "15:03", iq: "15:10" },
  { key: "maghrib", name: "MAGHRIB", time: "17:58", iq: "18:05" },
  { key: "isya", name: "ISYA", time: "18:59", iq: "19:10" },
];

const DEFAULT_SETTINGS = {
  accent: "#2f6fb2",
  bgType: "grad",
  bgPreset: "grad1",
  bgTop: "#3f7fc1",
  bgBottom: "#2f6fb2",
  bgValue: null,
  bgImages: [],
  bgVideos: [],
  patternOn: true,
  uploadedImage: null,
  updatedAt: Date.now(),

  masjidName: "Masjid Box",
  masjidAddr: "Jl. Contoh Alamat No. 123, Kota Anda",


  time: {
    mode: "ntp",              // "ntp" | "manual"
    ntpServer: "pool.ntp.org",
    ntpSyncIntervalMin: 60,   // sync tiap N menit (min 5)
    // untuk mode manual:
    manualBaseEpochMs: null,  // epoch ms yang diset user
    manualSetAtMs: null,      // Date.now() saat diset (untuk menghitung berjalan)
  },

  scheduleLayout: "bottom",
  centerMode: "auto",
  autoCountdownThresholdMin: 45,

  adzanScreenSec: 60,
  iqomahScreenSec: 45,

  blackoutAfterIqomahEnabled: false,
  blackoutAfterIqomahSec: 300,

  powerSaveEnabled: false,
  powerSaveRanges: [],

  // Suara indikator (chime) saat masuk fase adzan/iqomah
  soundEnabled: true,
  adzanSoundOn: true,
  iqomahSoundOn: true,
  soundVolume: 0.35,
  // AUDIO MP3
  adzanMp3Library: [],
  adzanAuto: {
    enabled: false,
    byPrayer: {
      subuh:   { enabled: true, fileId: null },
      dzuhur:  { enabled: true, fileId: null },
      ashar:   { enabled: true, fileId: null },
      maghrib: { enabled: true, fileId: null },
      isya:    { enabled: true, fileId: null },
    }
  },

  tilawahMp3Library: [],
  tilawahEnabled: false,
  tilawahSchedules: [],

  prayerSource: "manual",

  location: {
    cityId: null,
    cityName: "",
  },

  kemenag: {
    provider: "equran",
    area: { provinsi: "", kabkota: "" },
    cacheYear: null,
    cacheMonths: null,
    fetchedAt: null,
    generatedYMD: null,
    note: "",
  },

  manualCalc: {
    lat: null,
    lon: null,
    tzOffsetMin: 420,
    method: "Kemenag", // MWL | ISNA | UmmAlQura | Kemenag | Custom
    fajrAngle: 20,
    ishaAngle: 18,
    ishaInterval: null,
    asrMadhhab: "shafi", // shafi | hanafi
    offsetsMin: { imsak: -10, subuh: 0, syuruq: 0, dzuhur: 0, ashar: 0, maghrib: 0, isya: 0 },
    generatedYMD: null,
  },

  iqomahDelayMin: { subuh: 1, dzuhur: 7, ashar: 7, maghrib: 7, isya: 10 },

  prayers: PRAYER_DEFAULTS.map((p) => ({ ...p })),

  slidesOrder: [...SLIDE_IDS],
  slides: {
    mutePhone: { enabled: true, durationSec: 8, config: { title: "Matikan Suara HP", message: "Mohon nonaktifkan suara / mode senyap." } },
    announcement: { enabled: false, durationSec: 12, config: { title: "Pengumuman", text: "" } },
    imageSlide: { enabled: false, durationSec: 12, config: { title: "Slide Gambar", url: "" } },
    videoSlide: { enabled: false, durationSec: 12, config: { title: "Slide Video", url: "" } },
    event: { enabled: false, durationSec: 14, config: { title: "Acara", when: "", where: "", text: "" } },
    clock: { enabled: false, durationSec: 10, config: { title: "Jam", style: "digital" } },
    donationCampaign: { enabled: false, durationSec: 12, config: { title: "Donasi", text: "", qrUrl: "" } },
  },
};

function deepMerge(base, extra) {
  const out = { ...base, ...(extra || {}) };

  const TITLE_MIGRATE = {
    "Mute your phone": "Matikan Suara HP",
    "Mute Your Phone": "Matikan Suara HP",
    "Announcement": "Pengumuman",
    "Ramadhan info": "Info Ramadhan",
    "Ramadhan Info": "Info Ramadhan",
    "Event": "Acara",
    "Clock": "Jam",
    "Donations campaign": "Kampanye Donasi",
    "Donations": "Donasi",
  };

  const baseIdOf = (id) => String(id || "").split("__")[0] || "";

  out.slides = { ...(base.slides || {}) };
  const inSlides = (extra && extra.slides) || {};
  for (const id of Object.keys(inSlides)) {
    const baseId = baseIdOf(id);
    if (!SLIDE_IDS.includes(baseId)) continue;
    const baseShape = (base.slides && base.slides[baseId]) ? base.slides[baseId] : {};
    const incoming = inSlides[id] || {};
    out.slides[id] = {
      ...baseShape,
      ...(out.slides[id] || {}),
      ...incoming,
      config: {
        ...((baseShape && baseShape.config) ? baseShape.config : {}),
        ...(((out.slides[id] || {}).config) ? (out.slides[id] || {}).config : {}),
        ...((incoming && incoming.config) ? incoming.config : {}),
      },
    };
  }

  for (const id of Object.keys(out.slides)) {
    if (!SLIDE_IDS.includes(baseIdOf(id))) delete out.slides[id];
  }

  for (const id of SLIDE_IDS) {
    const sl = out.slides && out.slides[id];
    if (!sl || !sl.config) continue;
    const t = (typeof sl.config.title === "string") ? sl.config.title.trim() : "";
    if (TITLE_MIGRATE[t]) sl.config.title = TITLE_MIGRATE[t];
  }

  const normalizeSlideUrl = (val, kind) => {
    const u = (typeof val === "string") ? val.trim() : "";
    if (!u) return "";
    if (u.startsWith("/uploads/")) {
      return isSafeUploadUrlKind(u, kind) ? u : "";
    }
    try {
      const urlObj = new URL(u);
      if (urlObj.protocol === "http:" || urlObj.protocol === "https:") return u;
      return "";
    } catch (e) {
      return "";
    }
  };
  for (const sid of Object.keys(out.slides || {})) {
    const baseId = baseIdOf(sid);
    const sl = out.slides[sid];
    if (!sl || !sl.config) continue;
    if (baseId === "imageSlide") sl.config.url = normalizeSlideUrl(sl.config.url, "image");
    if (baseId === "videoSlide") sl.config.url = normalizeSlideUrl(sl.config.url, "video");
  }

  const order = Array.isArray(out.slidesOrder) ? out.slidesOrder : [...SLIDE_IDS];
  const uniq = [];
  for (const id of order) {
    if (SLIDE_IDS.includes(baseIdOf(id)) && !uniq.includes(id)) uniq.push(id);
  }
  for (const id of SLIDE_IDS) if (!uniq.includes(id)) uniq.push(id);
  out.slidesOrder = uniq;

  if (!["bottom", "left", "hide"].includes(out.scheduleLayout)) out.scheduleLayout = "bottom";
  if (!["countdown", "slides", "auto"].includes(out.centerMode)) out.centerMode = "auto";
  const thr = Number(out.autoCountdownThresholdMin);
  out.autoCountdownThresholdMin = Number.isFinite(thr) ? Math.max(1, Math.min(240, thr)) : DEFAULT_SETTINGS.autoCountdownThresholdMin;

  const adz = Number(out.adzanScreenSec);
  out.adzanScreenSec = Number.isFinite(adz) ? Math.max(0, Math.min(600, adz)) : DEFAULT_SETTINGS.adzanScreenSec;

  const iq = Number(out.iqomahScreenSec);
  out.iqomahScreenSec = Number.isFinite(iq) ? Math.max(0, Math.min(600, iq)) : DEFAULT_SETTINGS.iqomahScreenSec;

  out.blackoutAfterIqomahEnabled = !!out.blackoutAfterIqomahEnabled;
  const blk = Number(out.blackoutAfterIqomahSec);
  out.blackoutAfterIqomahSec = Number.isFinite(blk) ? Math.max(0, Math.min(3600, Math.round(blk))) : DEFAULT_SETTINGS.blackoutAfterIqomahSec;

  out.powerSaveEnabled = !!out.powerSaveEnabled;
  const isHHMMv = (v) => (typeof v === "string") && /^([01]\d|2[0-3]):[0-5]\d$/.test(v);
  const rangesIn = Array.isArray(out.powerSaveRanges) ? out.powerSaveRanges : [];
  out.powerSaveRanges = rangesIn
    .filter(r => r && typeof r === "object")
    .map(r => ({
      start: isHHMMv(r.start) ? r.start : "21:00",
      end: isHHMMv(r.end) ? r.end : "03:00",
    }))
    .slice(0, 10);

  // sound toggles
  out.soundEnabled = !!out.soundEnabled;
  out.adzanSoundOn = (out.adzanSoundOn !== false);
  out.iqomahSoundOn = (out.iqomahSoundOn !== false);
  const svv = Number(out.soundVolume ?? DEFAULT_SETTINGS.soundVolume);
  out.soundVolume = Number.isFinite(svv) ? Math.max(0, Math.min(1, svv)) : DEFAULT_SETTINGS.soundVolume;


  if (!["manual", "manual_calc_offline", "kemenag_offline"].includes(out.prayerSource)) out.prayerSource = "manual";

  const inLoc = (out.location || {});
  out.location = {
    cityId: (inLoc.cityId != null) ? String(inLoc.cityId) : null,
    cityName: (typeof inLoc.cityName === "string") ? inLoc.cityName.trim().slice(0, 80) : "",
  };

  const inKm = (out.kemenag || {});
  out.kemenag = {
    provider: (typeof inKm.provider === "string" ? String(inKm.provider) : "equran"),
    area: {
      provinsi: (inKm.area && typeof inKm.area.provinsi === "string") ? inKm.area.provinsi.trim().slice(0, 80) : "",
      kabkota: (inKm.area && typeof inKm.area.kabkota === "string") ? inKm.area.kabkota.trim().slice(0, 80) : "",
    },
    cacheYear: Number.isFinite(Number(inKm.cacheYear)) ? Number(inKm.cacheYear) : null,
    cacheMonths: (inKm.cacheMonths && typeof inKm.cacheMonths === "object") ? inKm.cacheMonths : null,
    fetchedAt: Number.isFinite(Number(inKm.fetchedAt)) ? Number(inKm.fetchedAt) : null,
    generatedYMD: (typeof inKm.generatedYMD === "string") ? inKm.generatedYMD : null,
    note: (typeof inKm.note === "string") ? inKm.note.trim().slice(0, 200) : "",
  };

  const inMc = (out.manualCalc && typeof out.manualCalc === "object") ? out.manualCalc : {};
  const pickNum = (v)=>{ const n = Number(v); return Number.isFinite(n) ? n : null; };
  const lat = pickNum(inMc.lat); const lon = pickNum(inMc.lon);
  const tz = pickNum(inMc.tzOffsetMin);
  const mth = (typeof inMc.method === "string") ? inMc.method : "Kemenag";
  const okMethods = ["MWL","ISNA","UmmAlQura","Kemenag","Custom"];
  const method = okMethods.includes(mth) ? mth : "Kemenag";

  const fajrA = pickNum(inMc.fajrAngle);
  const ishaA = pickNum(inMc.ishaAngle);
  const ishaI = pickNum(inMc.ishaInterval);

  const asr = (typeof inMc.asrMadhhab === "string") ? inMc.asrMadhhab : "shafi";
  const asrMadhhab = (asr === "hanafi") ? "hanafi" : "shafi";

  const inOff = (inMc.offsetsMin && typeof inMc.offsetsMin === "object") ? inMc.offsetsMin : {};
  const clampInt = (v, a, b)=>{ const n = Math.round(Number(v)); return Number.isFinite(n) ? Math.max(a, Math.min(b, n)) : 0; };
  const offsetsMin = {
    imsak: clampInt(inOff.imsak, -180, 180),
    subuh: clampInt(inOff.subuh, -180, 180),
    syuruq: clampInt(inOff.syuruq, -180, 180),
    dzuhur: clampInt(inOff.dzuhur, -180, 180),
    ashar: clampInt(inOff.ashar, -180, 180),
    maghrib: clampInt(inOff.maghrib, -180, 180),
    isya: clampInt(inOff.isya, -180, 180),
  };

  out.manualCalc = {
    lat: (lat==null) ? null : Math.max(-90, Math.min(90, lat)),
    lon: (lon==null) ? null : Math.max(-180, Math.min(180, lon)),
    tzOffsetMin: (tz==null) ? 420 : Math.max(-720, Math.min(840, Math.round(tz))),
    method,
    fajrAngle: (fajrA==null) ? (method==="ISNA"?15:(method==="MWL"?18:(method==="UmmAlQura"?18.5:20))) : Math.max(0, Math.min(30, fajrA)),
    ishaAngle: (ishaA==null) ? (method==="ISNA"?15:(method==="MWL"?17:(method==="Kemenag"?18:18))) : Math.max(0, Math.min(30, ishaA)),
    ishaInterval: (ishaI==null || ishaI<=0) ? null : Math.max(1, Math.min(240, Math.round(ishaI))),
    asrMadhhab,
    offsetsMin,
    generatedYMD: (typeof inMc.generatedYMD === "string" && /^\d{4}-\d{2}-\d{2}$/.test(inMc.generatedYMD)) ? inMc.generatedYMD : null,
  };

  out.iqomahDelayMin = { ...(base.iqomahDelayMin || {}), ...(out.iqomahDelayMin || {}) };
  for (const k of ["subuh", "dzuhur", "ashar", "maghrib", "isya"]) {
    const v = Number(out.iqomahDelayMin[k]);
    out.iqomahDelayMin[k] = Number.isFinite(v) ? Math.max(0, Math.min(120, Math.round(v))) : DEFAULT_SETTINGS.iqomahDelayMin[k];
  }

  const _defPr = Array.isArray(PRAYER_DEFAULTS) ? PRAYER_DEFAULTS : [];
  const _inPr = Array.isArray(out.prayers) ? out.prayers : [];
  const _byKey = {};
  for (const p of _inPr) {
    if (!p || typeof p !== "object") continue;
    const kk = String(p.key || "").toLowerCase();
    if (kk) _byKey[kk] = p;
  }
  const _isHHMM = (v) => (typeof v === "string") && /^([01]\d|2[0-3]):[0-5]\d$/.test(v);
  out.prayers = _defPr.map((def) => {
    const p = _byKey[String(def.key || "").toLowerCase()] || {};
    const time = _isHHMM(p.time) ? p.time : def.time;
    const iqv = _isHHMM(p.iq) ? p.iq : (p.iq == null || p.iq === "" ? null : def.iq);
    return { key: def.key, name: def.name, time, iq: iqv };
  });

  if (!["grad", "custom", "image", "video"].includes(out.bgType)) out.bgType = "grad";

  const normList = (v, kind) => {
    const arr = Array.isArray(v) ? v : [];
    const cleaned = [];
    for (const it of arr) {
      if (typeof it !== "string") continue;
      const u = it.trim();
      if (!isSafeUploadUrlKind(u, kind)) continue;
      if (!cleaned.includes(u)) cleaned.push(u);
      if (cleaned.length >= 10) break;
    }
    return cleaned;
  };
  out.bgImages = normList(out.bgImages, "image");
  out.bgVideos = normList(out.bgVideos, "video");

  if (out.bgType === "image") {
    const legacy = (typeof out.bgValue === "string" && isSafeUploadUrlKind(out.bgValue, "image"))
      ? out.bgValue
      : (typeof out.uploadedImage === "string" && isSafeUploadUrlKind(out.uploadedImage, "image") ? out.uploadedImage : null);
    if (legacy && !out.bgImages.includes(legacy)) out.bgImages = [legacy, ...out.bgImages].slice(0, 10);
  }

  if (out.bgType === "video") {
    const legacy = (typeof out.bgValue === "string" && isSafeUploadUrlKind(out.bgValue, "video")) ? out.bgValue : null;
    if (legacy && !out.bgVideos.includes(legacy)) out.bgVideos = [legacy, ...out.bgVideos].slice(0, 10);
  }

  if (out.bgType === "image" && !isSafeUploadUrlKind(out.bgValue, "image")) out.bgValue = out.bgImages[0] || null;
  if (out.bgType === "video" && !isSafeUploadUrlKind(out.bgValue, "video")) out.bgValue = out.bgVideos[0] || null;

  if (typeof out.masjidName !== "string") out.masjidName = DEFAULT_SETTINGS.masjidName;
  if (typeof out.masjidAddr !== "string") out.masjidAddr = DEFAULT_SETTINGS.masjidAddr;
  out.masjidName = out.masjidName.trim().slice(0, 120);
  out.masjidAddr = out.masjidAddr.trim().slice(0, 160);

  // AUDIO defaults/normalize
  out.adzanMp3Library = Array.isArray(out.adzanMp3Library) ? out.adzanMp3Library : [];
  out.adzanMp3Library = out.adzanMp3Library
    .map(x => ({
      id: (x && typeof x.id === "string" && x.id.startsWith("/uploads/")) ? x.id : (x && typeof x.url === "string" ? x.url : ""),
      url: (x && typeof x.url === "string") ? x.url : (x && typeof x.id === "string" ? x.id : ""),
      name: (x && typeof x.name === "string") ? x.name.slice(0, 80) : "audio.mp3",
      uploadedAt: Number(x && x.uploadedAt) || 0,
    }))
    .filter(x => isSafeUploadUrl(x.url) && AUDIO_EXT.has(path.extname(x.url).toLowerCase()))
    .slice(0, 80);

  out.adzanAuto = (out.adzanAuto && typeof out.adzanAuto === "object") ? out.adzanAuto : {};
  out.adzanAuto.enabled = !!out.adzanAuto.enabled;
  out.adzanAuto.byPrayer = (out.adzanAuto.byPrayer && typeof out.adzanAuto.byPrayer === "object") ? out.adzanAuto.byPrayer : {};
  for (const k of ["subuh","dzuhur","ashar","maghrib","isya"]) {
    const cur = out.adzanAuto.byPrayer[k] && typeof out.adzanAuto.byPrayer[k] === "object" ? out.adzanAuto.byPrayer[k] : {};
    const enabled = (cur.enabled !== false);
    const fileId = (typeof cur.fileId === "string" && cur.fileId) ? cur.fileId : null;
    out.adzanAuto.byPrayer[k] = { enabled, fileId };
  }
  // pastikan fileId valid (ada di library), kalau tidak => null
  const adzanIds = new Set(out.adzanMp3Library.map(x=>x.id));
  for (const k of Object.keys(out.adzanAuto.byPrayer)) {
    const it = out.adzanAuto.byPrayer[k];
    if (it && it.fileId && !adzanIds.has(it.fileId)) it.fileId = null;
  }

  out.tilawahMp3Library = Array.isArray(out.tilawahMp3Library) ? out.tilawahMp3Library : [];
  out.tilawahMp3Library = out.tilawahMp3Library
    .map(x => ({
      id: (x && typeof x.id === "string" && x.id.startsWith("/uploads/")) ? x.id : (x && typeof x.url === "string" ? x.url : ""),
      url: (x && typeof x.url === "string") ? x.url : (x && typeof x.id === "string" ? x.id : ""),
      name: (x && typeof x.name === "string") ? x.name.slice(0, 80) : "audio.mp3",
      uploadedAt: Number(x && x.uploadedAt) || 0,
    }))
    .filter(x => isSafeUploadUrl(x.url) && AUDIO_EXT.has(path.extname(x.url).toLowerCase()))
    .slice(0, 120);

  out.tilawahEnabled = !!out.tilawahEnabled;
  out.tilawahSchedules = Array.isArray(out.tilawahSchedules) ? out.tilawahSchedules : [];
  const tilIds = new Set(out.tilawahMp3Library.map(x=>x.id));
  out.tilawahSchedules = out.tilawahSchedules
    .map(r => {
      const o = (r && typeof r === "object") ? r : {};
      const days = Array.isArray(o.days) ? o.days.map(n=>Number(n)).filter(n=>Number.isFinite(n) && n>=0 && n<=6) : [1,2,3,4,5,6,0];
      const start = isHHMM(o.start) ? o.start : "05:00";
      const end = isHHMM(o.end) ? o.end : "06:00";
      const enabled = (o.enabled !== false);
      const fileId = (typeof o.fileId === "string" && tilIds.has(o.fileId)) ? o.fileId : null;
      return { enabled, days: Array.from(new Set(days)).slice(0,7), start, end, fileId };
    })
    .slice(0, 60);


  return out;
}

function readSettings() {
  // 1) coba settings.json
  const main = safeReadJsonFile(SETTINGS_FILE);
  if (main) return deepMerge(DEFAULT_SETTINGS, main);

  // 2) fallback ke backup
  const bak = safeReadJsonFile(SETTINGS_BAK_FILE);
  if (bak) return deepMerge(DEFAULT_SETTINGS, bak);

  // 3) fallback default
  return DEFAULT_SETTINGS;
}

function writeSettings(s) {
  const merged = deepMerge(DEFAULT_SETTINGS, s);
  const out = { ...merged, updatedAt: Date.now() };

  // backup dulu file lama (kalau ada), lalu write atomic
  backupSettingsIfAny();
  atomicWriteJsonFile(SETTINGS_FILE, out);

  return out;
}

/* =========================
   TIME HELPERS
========================= */
function pad2(n) { return String(n).padStart(2, "0"); }
function isHHMM(v) { return (typeof v === "string") && /^([01]\d|2[0-3]):[0-5]\d$/.test(v); }
function hhmmToMin(hhmm) {
  if (!isHHMM(hhmm)) return null;
  const [h, m] = hhmm.split(":").map((x) => parseInt(x, 10));
  return h * 60 + m;
}
function minToHHMM(min) {
  const m = ((min % 1440) + 1440) % 1440;
  return `${pad2(Math.floor(m / 60))}:${pad2(m % 60)}`;
}
function diffMinutes(hhmmA, hhmmB) {
  const a = hhmmToMin(hhmmA);
  const b = hhmmToMin(hhmmB);
  if (a == null || b == null) return null;
  return a - b;
}
function addMinutesToHHMM(hhmm, deltaMin) {
  const a = hhmmToMin(hhmm);
  if (a == null) return null;
  return minToHHMM(a + deltaMin);
}
function todayYMD() {
  const d = new Date();
  return `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())}`;
}


function ymdWithOffset(offsetMin) {
  const off = Number.isFinite(Number(offsetMin)) ? Number(offsetMin) : 0;
  const d = new Date(Date.now() + off * 60 * 1000);
  // gunakan UTC getter karena kita sudah shift
  return `${d.getUTCFullYear()}-${pad2(d.getUTCMonth() + 1)}-${pad2(d.getUTCDate())}`;
}

function dateToHHMM(d) {
  if (!(d instanceof Date) || isNaN(d.getTime())) return null;
  const h = pad2(d.getHours());
  const m = pad2(d.getMinutes());
  return `${h}:${m}`;
}


/* =========================
   VIRTUAL CLOCK (NTP / MANUAL)
========================= */
const dgram = require("dgram");

let _ntp = {
  offsetMs: 0,
  lastSyncAt: 0,
  lastOk: false,
  lastErr: "",
  server: "pool.ntp.org",
};

function ntpQueryOnce(serverHost, timeoutMs = 2000) {
  return new Promise((resolve, reject) => {
    const client = dgram.createSocket("udp4");
    const msg = Buffer.alloc(48);
    // LI=0, VN=3, Mode=3 (client)
    msg[0] = 0x1b;

    let done = false;
    const finish = (err, val) => {
      if (done) return;
      done = true;
      try { client.close(); } catch (e) {}
      if (err) reject(err);
      else resolve(val);
    };

    client.once("error", (err) => finish(err, null));
    client.send(msg, 0, msg.length, 123, serverHost, (err) => {
      if (err) return finish(err, null);
    });

    const to = setTimeout(() => finish(new Error("timeout"), null), timeoutMs);
    client.once("message", (buf) => {
      clearTimeout(to);
      if (!Buffer.isBuffer(buf) || buf.length < 48) return finish(new Error("bad_packet"), null);

      // Transmit Timestamp starts at byte 40 (seconds since 1900)
      const sec = buf.readUInt32BE(40);
      const frac = buf.readUInt32BE(44);

      // convert to ms
      const NTP_TO_UNIX = 2208988800; // seconds between 1900 and 1970
      const unixSec = sec - NTP_TO_UNIX;
      const ms = (unixSec * 1000) + Math.round((frac / 2 ** 32) * 1000);
      finish(null, ms);
    });
  });
}

async function ntpSyncFromSettings(settings) {
  const s = deepMerge(DEFAULT_SETTINGS, settings || {});
  const cfg = (s.time && typeof s.time === "object") ? s.time : DEFAULT_SETTINGS.time;

  const host = String(cfg.ntpServer || "pool.ntp.org").trim() || "pool.ntp.org";
  _ntp.server = host;

  try {
    const ntpMs = await ntpQueryOnce(host, 2000);
    const off = ntpMs - Date.now();
    _ntp.offsetMs = Math.max(-24 * 3600 * 1000, Math.min(24 * 3600 * 1000, off)); // clamp 24 jam
    _ntp.lastSyncAt = Date.now();
    _ntp.lastOk = true;
    _ntp.lastErr = "";
  } catch (e) {
    _ntp.lastSyncAt = Date.now();
    _ntp.lastOk = false;
    _ntp.lastErr = String(e && e.message ? e.message : e);
  }
}

function getEffectiveNowMs(settings) {
  const s = deepMerge(DEFAULT_SETTINGS, settings || {});
  const t = (s.time && typeof s.time === "object") ? s.time : DEFAULT_SETTINGS.time;

  if (t.mode === "manual") {
    const base = Number(t.manualBaseEpochMs);
    const setAt = Number(t.manualSetAtMs);
    if (Number.isFinite(base) && Number.isFinite(setAt) && setAt > 0) {
      return base + (Date.now() - setAt);
    }
    // fallback jika data manual belum valid
    return Date.now();
  }

  // mode NTP (default)
  return Date.now() + Number(_ntp.offsetMs || 0);
}

function getEffectiveNowDate(settings) {
  return new Date(getEffectiveNowMs(settings));
}

// jadwalkan sync NTP periodik (berdasarkan settings terbaru)
let _ntpTimer = null;
function scheduleNtpSync() {
  try { if (_ntpTimer) clearInterval(_ntpTimer); } catch (e) {}

  const cur = readSettings();
  const t = (cur.time && typeof cur.time === "object") ? cur.time : DEFAULT_SETTINGS.time;
  const everyMin = Math.max(5, Math.min(24 * 60, Math.round(Number(t.ntpSyncIntervalMin || 60))));
  const mode = (t.mode === "manual") ? "manual" : "ntp";

  if (mode !== "ntp") {
    // tetap lakukan sync sekali-sekali supaya kalau user balik ke NTP langsung siap
    _ntpTimer = setInterval(() => ntpSyncFromSettings(readSettings()), everyMin * 60 * 1000);
    return;
  }

  // sync sekarang + interval
  ntpSyncFromSettings(cur);
  _ntpTimer = setInterval(() => ntpSyncFromSettings(readSettings()), everyMin * 60 * 1000);
}


function addMinutesToDate(d, minutes) {
  return new Date(d.getTime() + Number(minutes) * 60 * 1000);
}


/* =========================
   HTTP JSON (no deps)
========================= */
function httpsGetJson(url, timeoutMs = 15000) {
  return new Promise((resolve, reject) => {
    const req = https.get(url, { headers: { "User-Agent": "layar-sholat/1.0" } }, (res) => {
      let data = "";
      res.setEncoding("utf8");
      res.on("data", (chunk) => (data += chunk));
      res.on("end", () => {
        try {
          const json = JSON.parse(data);
          resolve({ status: res.statusCode, json });
        } catch (e) {
          reject(new Error("bad_json"));
        }
      });
    });
    req.on("error", reject);
    req.setTimeout(timeoutMs, () => { req.destroy(new Error("timeout")); });
  });
}

function httpsJson(method, url, bodyObj = null, timeoutMs = 15000) {
  return new Promise((resolve, reject) => {
    const u = new URL(url);
    const body = bodyObj ? Buffer.from(JSON.stringify(bodyObj), "utf8") : null;

    const opts = {
      method: String(method || "GET").toUpperCase(),
      hostname: u.hostname,
      port: u.port || 443,
      path: u.pathname + (u.search || ""),
      headers: {
        "User-Agent": "layar-sholat/1.0",
        "Accept": "application/json",
      },
    };

    if (body) {
      opts.headers["Content-Type"] = "application/json";
      opts.headers["Content-Length"] = body.length;
    }

    const req = https.request(opts, (res) => {
      let data = "";
      res.setEncoding("utf8");
      res.on("data", (chunk) => (data += chunk));
      res.on("end", () => {
        try {
          const json = JSON.parse(data);
          resolve({ status: res.statusCode, json });
        } catch (e) {
          reject(new Error("bad_json"));
        }
      });
    });

    req.on("error", reject);
    req.setTimeout(timeoutMs, () => req.destroy(new Error("timeout")));
    if (body) req.write(body);
    req.end();
  });
}

/* =========================
   KEMENAG OFFLINE (EQuran.id)
========================= */
const EQURAN_PROV_URL = "https://equran.id/api/v2/shalat/provinsi";
const EQURAN_KABKOTA_URL = "https://equran.id/api/v2/shalat/kabkota";
const EQURAN_MONTH_URL = "https://equran.id/api/v2/shalat";

let eqProvCache = { at: 0, data: [] };
let eqKabCache = { at: 0, map: {} };

async function equranGetProvinsiCached() {
  const now = Date.now();
  if (eqProvCache.data.length && (now - eqProvCache.at) < 24 * 60 * 60 * 1000) return eqProvCache.data;
  const { status, json } = await httpsJson("GET", EQURAN_PROV_URL, null);
  if (status !== 200) throw new Error("equran_prov_failed");
  const arr = (json && (json.data || json.results || json.provinsi)) || [];
  const list = Array.isArray(arr) ? arr : [];
  const out = list.map(x => String(x).trim()).filter(Boolean);
  eqProvCache = { at: now, data: out };
  return out;
}

async function equranGetKabKotaCached(provinsi) {
  const p = String(provinsi || "").trim();
  if (!p) return [];
  const now = Date.now();
  const hit = eqKabCache.map[p];
  if (hit && Array.isArray(hit) && (now - eqKabCache.at) < 24 * 60 * 60 * 1000) return hit;

  const { status, json } = await httpsJson("POST", EQURAN_KABKOTA_URL, { provinsi: p });
  if (status !== 200) throw new Error("equran_kabkota_failed");
  const arr = (json && (json.data || json.results || json.kabkota)) || [];
  const list = Array.isArray(arr) ? arr : [];
  const out = list.map(x => String(x).trim()).filter(Boolean);

  if ((now - eqKabCache.at) >= 24 * 60 * 60 * 1000) eqKabCache = { at: now, map: {} };
  eqKabCache.at = now;
  eqKabCache.map[p] = out;
  return out;
}

function pickEquranMonthPayload(json) {
  if (!json || typeof json !== "object") return null;
  if (json.data && typeof json.data === "object") return json.data;
  if (json.results && typeof json.results === "object") return json.results;
  return null;
}

function pickEquranMonthList(payload) {
  if (!payload) return [];
  const cands = [
    payload.jadwal,
    payload.data && payload.data.jadwal,
    payload.data && payload.data.data && payload.data.data.jadwal,
    payload.list,
  ].filter(Boolean);
  for (const c of cands) if (Array.isArray(c)) return c;
  if (Array.isArray(payload)) return payload;
  return [];
}

function pickEquranDayFromMonthList(monthList, ymd) {
  if (!Array.isArray(monthList)) return null;
  const target = String(ymd || "");
  for (const it of monthList) {
    if (!it || typeof it !== "object") continue;
    const t = String(it.tanggal || it.date || it.ymd || it.hari || "").trim();
    if (t === target) return it;
    if (/^\d{1,2}$/.test(t)) {
      const dd = pad2(parseInt(t, 10));
      if (target.endsWith("-" + dd)) return it;
    }
  }
  return null;
}

function pickEquranTimesFromDay(dayObj) {
  if (!dayObj || typeof dayObj !== "object") return null;
  const times = {
    imsak: dayObj.imsak,
    subuh: dayObj.subuh,
    syuruq: (dayObj.terbit || dayObj.syuruq || dayObj.sunrise),
    dzuhur: (dayObj.dzuhur || dayObj.dhuhr),
    ashar: (dayObj.ashar || dayObj.asr),
    maghrib: dayObj.maghrib,
    isya: (dayObj.isya || dayObj.isha),
  };
  let ok = 0;
  for (const k of Object.keys(times)) if (isHHMM(times[k])) ok++;
  if (ok < 3) return null;
  return times;
}

function buildPrayersFromTimes(times, iqomahDelayMin) {
  const delays = (iqomahDelayMin && typeof iqomahDelayMin === "object") ? iqomahDelayMin : DEFAULT_SETTINGS.iqomahDelayMin;
  const out = [];
  for (const def of PRAYER_DEFAULTS) {
    const t = (times && isHHMM(times[def.key])) ? times[def.key] : def.time;
    let iqv = null;
    if (["subuh", "dzuhur", "ashar", "maghrib", "isya"].includes(def.key)) {
      const dly = Number(delays[def.key]);
      if (Number.isFinite(dly)) iqv = addMinutesToHHMM(t, dly);
    }
    out.push({ key: def.key, name: def.name, time: t, iq: iqv });
  }
  return out;
}


function calcManualOfflineTimes({ ymd, manualCalc }) {
  if (!adhan) throw new Error("adhan_missing");
  const mc = (manualCalc && typeof manualCalc === "object") ? manualCalc : {};
  const lat = Number(mc.lat);
  const lon = Number(mc.lon);
  if (!Number.isFinite(lat) || !Number.isFinite(lon)) throw new Error("mc_latlon_missing");

  const tzOffsetMin = Number.isFinite(Number(mc.tzOffsetMin)) ? Number(mc.tzOffsetMin) : 0;

  // Tentukan tanggal berdasarkan timezone offset (bukan timezone OS)
  const useYMD = (typeof ymd === "string" && /^\d{4}-\d{2}-\d{2}$/.test(ymd)) ? ymd : ymdWithOffset(tzOffsetMin);
  const [Y,M,D] = useYMD.split("-").map(n=>parseInt(n,10));
  const dateLocal = new Date(Y, (M||1)-1, D||1);

  // delta offset = target tz - offset OS
  const osOffsetMin = -dateLocal.getTimezoneOffset();
  const deltaMin = tzOffsetMin - osOffsetMin;

  const coords = new adhan.Coordinates(lat, lon);

  // pilih parameter
  let params;
  const method = String(mc.method || "Kemenag");
  if (method === "MWL") params = adhan.CalculationMethod.MuslimWorldLeague();
  else if (method === "ISNA") params = adhan.CalculationMethod.NorthAmerica();
  else if (method === "UmmAlQura") params = adhan.CalculationMethod.UmmAlQura();
  else if (method === "Kemenag") params = adhan.CalculationMethod.MuslimWorldLeague(); // basis, sudut kita override
  else params = adhan.CalculationMethod.MuslimWorldLeague();

  // madhhab
  params.madhab = (String(mc.asrMadhhab||"shafi")==="hanafi") ? adhan.Madhab.Hanafi : adhan.Madhab.Shafi;

  // override sudut / interval jika perlu
  const fa = Number(mc.fajrAngle);
  if (Number.isFinite(fa)) params.fajrAngle = fa;

  const ii = Number(mc.ishaInterval);
  if (Number.isFinite(ii) && ii > 0) {
    params.ishaInterval = Math.round(ii);
  } else {
    const ia = Number(mc.ishaAngle);
    if (Number.isFinite(ia)) params.ishaAngle = ia;
  }

  // Untuk preset Kemenag-ish: Subuh 20°, Isya 18°
  if (method === "Kemenag") {
    params.fajrAngle = Number.isFinite(fa) ? fa : 20;
    if (!(Number.isFinite(ii) && ii > 0)) params.ishaAngle = Number.isFinite(Number(mc.ishaAngle)) ? Number(mc.ishaAngle) : 18;
  }

  const pt = new adhan.PrayerTimes(coords, dateLocal, params);

  // ambil jam:menit dari Date hasil adhan, lalu shift delta
  const shift = (d)=> dateToHHMM(addMinutesToDate(d, deltaMin));
  const fajr    = shift(pt.fajr);
  const sunrise = shift(pt.sunrise);
  const dhuhr   = shift(pt.dhuhr);
  const asr     = shift(pt.asr);
  const maghrib = shift(pt.maghrib);
  const isha    = shift(pt.isha);

  // IMSAK default = Subuh - 10 menit (bisa ditambah offset)
  let imsak = addMinutesToHHMM(fajr, -10);

  const off = (mc.offsetsMin && typeof mc.offsetsMin === "object") ? mc.offsetsMin : {};
  const applyOff = (hhmm, k)=>{
    const d = Number(off[k]);
    if (!isHHMM(hhmm)) return hhmm;
    if (!Number.isFinite(d) || d===0) return hhmm;
    return addMinutesToHHMM(hhmm, Math.round(d));
  };

  const times = {
    imsak:  applyOff(imsak, "imsak"),
    subuh:  applyOff(fajr, "subuh"),
    syuruq: applyOff(sunrise, "syuruq"),
    dzuhur: applyOff(dhuhr, "dzuhur"),
    ashar:  applyOff(asr, "ashar"),
    maghrib:applyOff(maghrib, "maghrib"),
    isya:   applyOff(isha, "isya"),
  };

  return { ymd: useYMD, times };
}

function ensureManualCalcDaily(settings) {
  const s = deepMerge(DEFAULT_SETTINGS, settings);
  if (s.prayerSource !== "manual_calc_offline") return { changed: false, settings: s };

  const tz = s.manualCalc ? s.manualCalc.tzOffsetMin : 0;
  const ymd = ymdWithOffset(tz);
  if (s.manualCalc && s.manualCalc.generatedYMD === ymd && Array.isArray(s.prayers) && s.prayers.length) {
    return { changed: false, settings: s };
  }

  try {
    const { times } = calcManualOfflineTimes({ ymd, manualCalc: s.manualCalc });
    const prayers = buildPrayersFromTimes(times, s.iqomahDelayMin);
    s.prayers = prayers;
    s.manualCalc = { ...(s.manualCalc||{}), generatedYMD: ymd };
    return { changed: true, settings: s };
  } catch (e) {
    // kalau gagal hitung (mis. lat/lon kosong), jangan ubah jadwal yang ada
    return { changed: false, settings: s };
  }
}




function getEquranTimesFromCache(settings, ymd) {
  const s = deepMerge(DEFAULT_SETTINGS, settings);
  const km = s.kemenag || {};
  const month = parseInt(String(ymd || "").split("-")[1] || "", 10);
  if (!Number.isFinite(month)) return null;
  const cache = km.cacheMonths && typeof km.cacheMonths === "object" ? km.cacheMonths : null;
  if (!cache) return null;
  const list = cache[String(month)];
  const dayObj = pickEquranDayFromMonthList(list, ymd);
  return pickEquranTimesFromDay(dayObj);
}

async function fetchEquranMonthSchedule({ provinsi, kabkota, year, month }) {
  const p = String(provinsi || "").trim();
  const k = String(kabkota || "").trim();
  if (!p || !k) throw new Error("equran_area_missing");
  const body = { provinsi: p, kabkota: k, bulan: Number(month), tahun: Number(year) };
  const { status, json } = await httpsJson("POST", EQURAN_MONTH_URL, body);
  if (status !== 200) throw new Error("equran_month_failed");
  const payload = pickEquranMonthPayload(json);
  const list = pickEquranMonthList(payload);
  if (!Array.isArray(list) || list.length === 0) throw new Error("equran_month_parse_failed");
  return { list, raw: json };
}

function ensureKemenagDaily(settings) {
  const s = deepMerge(DEFAULT_SETTINGS, settings);
  if (s.prayerSource !== "kemenag_offline") return { changed: false, settings: s };

  const ymd = todayYMD();
  if (s.kemenag && s.kemenag.generatedYMD === ymd) return { changed: false, settings: s };

  const times = getEquranTimesFromCache(s, ymd);
  if (!times) return { changed: false, settings: s };

  try {
    s.prayers = buildPrayersFromTimes(times, s.iqomahDelayMin);
    s.kemenag.generatedYMD = ymd;
    return { changed: true, settings: s };
  } catch {
    return { changed: false, settings: s };
  }
}

function deriveIqomahDelaysFromManual(prayers) {
  const delays = { ...DEFAULT_SETTINGS.iqomahDelayMin };
  if (!Array.isArray(prayers)) return delays;
  const byKey = {};
  for (const p of prayers) if (p && p.key) byKey[String(p.key).toLowerCase()] = p;
  for (const k of ["subuh", "dzuhur", "ashar", "maghrib", "isya"]) {
    const p = byKey[k];
    if (p && isHHMM(p.time) && isHHMM(p.iq)) {
      const d = diffMinutes(p.iq, p.time);
      if (d != null) delays[k] = Math.max(0, Math.min(120, Math.round(d)));
    }
  }
  return delays;
}

/* =========================
   AUTH API
========================= */
app.post("/api/login", (req, res) => {
  const { username, password } = req.body || {};
  if (typeof username !== "string" || typeof password !== "string") {
    return res.status(400).json({ ok: false, error: "bad_request" });
  }

  const auth = readAuth();
  const ok = username === auth.username && password === auth.password;
  if (!ok) return res.status(401).json({ ok: false, error: "invalid_credentials" });

  req.session.user = username;
  res.json({ ok: true, user: username });
});

app.get("/api/me", (req, res) => {
  if (req.session && req.session.user) return res.json({ ok: true, user: req.session.user });
  return res.status(401).json({ ok: false });
});

app.post("/api/logout", (req, res) => {
  req.session.destroy(() => res.json({ ok: true }));
});

app.post("/api/auth/change", requireAuth, (req, res) => {
  const { currentPassword, newUsername, newPassword } = req.body || {};
  if (typeof currentPassword !== "string") {
    return res.status(400).json({ ok: false, error: "bad_request" });
  }

  const auth = readAuth();
  if (currentPassword !== auth.password) {
    return res.status(401).json({ ok: false, error: "wrong_password" });
  }

  const u = (typeof newUsername === "string" && newUsername.trim()) ? newUsername.trim() : auth.username;
  const p = (typeof newPassword === "string" && newPassword.trim()) ? String(newPassword) : auth.password;

  if (u.length < 3) return res.status(400).json({ ok: false, error: "username_too_short" });
  if (p.length < 4) return res.status(400).json({ ok: false, error: "password_too_short" });

  writeAuth(u, p);
  req.session.destroy(() => res.json({ ok: true, user: u, relogin: true }));
});

/* =========================
   PRETTY ROUTES (tanpa .html)
========================= */
app.get("/", (req, res) => res.redirect("/display"));
app.get("/display", (req, res) => res.sendFile(path.join(publicDir, "display.html")));
app.get("/login", (req, res) => res.sendFile(path.join(publicDir, "login.html")));
app.get("/admin", requireAuth, (req, res) => res.sendFile(path.join(publicDir, "settings.html")));

/* =========================
   SETTINGS API
========================= */
app.get("/api/settings", (req, res) => {
  const cur = readSettings();

  // auto-regenerate harian jika perlu
  let ensured = ensureKemenagDaily(cur);
  ensured = ensureManualCalcDaily(ensured.settings);

  if (ensured.changed) {
    const saved = writeSettings(ensured.settings);
    return res.json(saved);
  }
  res.json(ensured.settings);
});


app.get("/api/timeinfo", (req, res) => {
  const s = readSettings();
  const nowMs = getEffectiveNowMs(s);
  const t = (s.time && typeof s.time === "object") ? s.time : DEFAULT_SETTINGS.time;

  res.json({
    mode: (t.mode === "manual") ? "manual" : "ntp",
    nowMs,
    nowIso: new Date(nowMs).toISOString(),
    ntp: {
      server: _ntp.server,
      lastSyncAt: _ntp.lastSyncAt,
      offsetMs: _ntp.offsetMs,
      ok: _ntp.lastOk,
      err: _ntp.lastOk ? "" : _ntp.lastErr,
    },
    manual: {
      manualBaseEpochMs: Number(t.manualBaseEpochMs) || null,
      manualSetAtMs: Number(t.manualSetAtMs) || null,
    },
  });
});

app.put("/api/settings", requireAuth, (req, res) => {
  const incoming = req.body || {};
  const saved = writeSettings(incoming);
  try { scheduleNtpSync(); } catch (e) {}
  res.json(saved);
});

/* =========================
   KEMENAG OFFLINE API (PROTECTED)
========================= */
app.get("/api/equran/provinsi", requireAuth, async (req, res) => {
  try {
    const list = await equranGetProvinsiCached();
    res.json({ ok: true, data: list });
  } catch (e) {
    res.status(500).json({ ok: false, error: "equran_prov_failed" });
  }
});

app.post("/api/equran/kabkota", requireAuth, async (req, res) => {
  try {
    const provinsi = String((req.body && req.body.provinsi) || "").trim();
    if (!provinsi) return res.status(400).json({ ok: false, error: "provinsi_required" });
    const list = await equranGetKabKotaCached(provinsi);
    res.json({ ok: true, data: list });
  } catch (e) {
    res.status(500).json({ ok: false, error: "equran_kabkota_failed" });
  }
});

/* =========================
   UPLOAD API
========================= */
app.post("/api/upload/image", requireAuth, uploadImage.single("file"), (req, res) => {
  try {
    if (!req.file) return res.status(400).json({ ok: false, error: "no_file" });
    return res.json({ ok: true, url: `/uploads/${req.file.filename}` });
  } catch (e) {
    return res.status(500).json({ ok: false, error: "upload_failed", detail: String(e && e.message ? e.message : e) });
  }
});

app.post("/api/upload/video", requireAuth, uploadVideo.single("file"), (req, res) => {
  try {
    if (!req.file) return res.status(400).json({ ok: false, error: "no_file" });
    return res.json({ ok: true, url: `/uploads/${req.file.filename}` });
  } catch (e) {
    return res.status(500).json({ ok: false, error: "upload_failed", detail: String(e && e.message ? e.message : e) });
  }
});

app.post("/api/upload/slide-image", requireAuth, uploadSlideImage.single("file"), (req, res) => {
  try {
    if (!req.file) return res.status(400).json({ ok: false, error: "no_file" });
    return res.json({ ok: true, url: `/uploads/${req.file.filename}` });
  } catch (e) {
    return res.status(500).json({ ok: false, error: "upload_failed", detail: String(e && e.message ? e.message : e) });
  }
});

app.post("/api/upload/slide-video", requireAuth, uploadSlideVideo.single("file"), (req, res) => {
  try {
    if (!req.file) return res.status(400).json({ ok: false, error: "no_file" });
    return res.json({ ok: true, url: `/uploads/${req.file.filename}` });
  } catch (e) {
    return res.status(500).json({ ok: false, error: "upload_failed", detail: String(e && e.message ? e.message : e) });
  }
});

app.post("/api/upload/delete", requireAuth, (req, res) => {
  try {
    const url = String((req.body && req.body.url) || "").trim();
    const p = uploadPathFromUrl(url);
    if (!p) return res.status(400).json({ ok: false, error: "bad_url" });

    if (fs.existsSync(p)) {
      try { fs.unlinkSync(p); } catch (e) {
        return res.status(500).json({ ok: false, error: "delete_failed", detail: String(e && e.message ? e.message : e) });
      }
    }
    return res.json({ ok: true });
  } catch (e) {
    return res.status(500).json({ ok: false, error: "delete_failed", detail: String(e && e.message ? e.message : e) });
  }
});


/* =========================
   AUDIO MP3 API (PROTECTED)
   - kind=adzan | tilawah
========================= */
function pruneAudioRefs(settings, url){
  const s = deepMerge(DEFAULT_SETTINGS, settings);
  const u = String(url || "");
  if (u){
    s.adzanMp3Library = (Array.isArray(s.adzanMp3Library) ? s.adzanMp3Library : []).filter(x => (x && x.id) !== u && (x && x.url) !== u);
    s.tilawahMp3Library = (Array.isArray(s.tilawahMp3Library) ? s.tilawahMp3Library : []).filter(x => (x && x.id) !== u && (x && x.url) !== u);

    if (s.adzanAuto && s.adzanAuto.byPrayer){
      for (const k of Object.keys(s.adzanAuto.byPrayer)){
        const it = s.adzanAuto.byPrayer[k];
        if (it && it.fileId === u) it.fileId = null;
      }
    }
    s.tilawahSchedules = (Array.isArray(s.tilawahSchedules) ? s.tilawahSchedules : []).map(r => {
      const o = (r && typeof r === "object") ? { ...r } : {};
      if (o.fileId === u) o.fileId = null;
      return o;
    });
  }
  return s;
}

app.post("/api/audio/upload", requireAuth, uploadAudioMp3.single("file"), (req, res) => {
  try {
    if (!req.file) return res.status(400).json({ ok: false, error: "no_file" });
    const kind = String((req.query && req.query.kind) || "").toLowerCase() === "tilawah" ? "tilawah" : "adzan";
    const url = `/uploads/${req.file.filename}`;
    const item = { id: url, url, name: String(req.file.originalname || "audio.mp3").slice(0, 80), uploadedAt: Date.now() };

    const cur = readSettings();
    const merged = deepMerge(DEFAULT_SETTINGS, cur);
    if (kind === "tilawah") {
      merged.tilawahMp3Library = Array.isArray(merged.tilawahMp3Library) ? merged.tilawahMp3Library : [];
      merged.tilawahMp3Library = [item, ...merged.tilawahMp3Library.filter(x => (x && x.id) !== item.id)].slice(0, 120);
    } else {
      merged.adzanMp3Library = Array.isArray(merged.adzanMp3Library) ? merged.adzanMp3Library : [];
      merged.adzanMp3Library = [item, ...merged.adzanMp3Library.filter(x => (x && x.id) !== item.id)].slice(0, 80);
    }
    const saved = writeSettings(merged);
    res.json({ ok: true, item, settings: saved });
  } catch (e) {
    return res.status(500).json({ ok: false, error: "upload_failed", detail: String(e && e.message ? e.message : e) });
  }
});

app.post("/api/audio/delete", requireAuth, (req, res) => {
  try {
    const url = String((req.body && req.body.url) || "").trim();
    const p = uploadPathFromUrl(url);
    if (!p) return res.status(400).json({ ok: false, error: "bad_url" });

    const ext = path.extname(p).toLowerCase();
    if (!AUDIO_EXT.has(ext)) return res.status(400).json({ ok: false, error: "not_audio" });

    if (fs.existsSync(p)) {
      try { fs.unlinkSync(p); } catch (e) {
        return res.status(500).json({ ok: false, error: "delete_failed", detail: String(e && e.message ? e.message : e) });
      }
    }

    const cur = readSettings();
    const next = pruneAudioRefs(cur, url);
    const saved = writeSettings(next);
    return res.json({ ok: true, settings: saved });
  } catch (e) {
    return res.status(500).json({ ok: false, error: "delete_failed", detail: String(e && e.message ? e.message : e) });
  }
});


/* =========================
   KEMENAG SETUP (download cache 1 tahun)
========================= */
app.post("/api/kemenag/setup", requireAuth, async (req, res) => {
  try {
    const body = req.body || {};
    const provinsi = String(body.provinsi || "").trim();
    const kabkota = String(body.kabkota || "").trim();
    if (!provinsi || !kabkota) {
      return res.status(400).json({ ok: false, error: "area_required", hint: "Pilih provinsi & kab/kota dulu." });
    }

    let iqomahDelayMin = body.iqomahDelayMin && typeof body.iqomahDelayMin === "object" ? body.iqomahDelayMin : null;
    const cur = readSettings();
    const derivedDelay = deriveIqomahDelaysFromManual(cur.prayers);
    iqomahDelayMin = { ...derivedDelay, ...(iqomahDelayMin || {}) };

    const year = new Date().getFullYear();

    const cacheMonths = {};
    for (let month = 1; month <= 12; month++) {
      const monthData = await fetchEquranMonthSchedule({ provinsi, kabkota, year, month });
      cacheMonths[String(month)] = monthData.list;
    }

    const ymd = todayYMD();
    const mm = String(parseInt(ymd.split("-")[1], 10));
    const todayDay = pickEquranDayFromMonthList(cacheMonths[mm], ymd);
    const todayTimes = pickEquranTimesFromDay(todayDay);

    if (!todayTimes) {
      return res.status(500).json({ ok: false, error: "cache_build_failed", hint: "Gagal membaca jadwal dari EQuran. Coba ulangi setup." });
    }

    const next = deepMerge(cur, {
      prayerSource: "kemenag_offline",
      location: {
        cityId: `equran:${provinsi}::${kabkota}`,
        cityName: `${kabkota}, ${provinsi}`,
      },
      iqomahDelayMin,
      kemenag: {
        provider: "equran",
        area: { provinsi, kabkota },
        cacheYear: year,
        cacheMonths,
        fetchedAt: Date.now(),
        generatedYMD: ymd,
        note: `Cache EQuran.id untuk tahun ${year}`,
      },
      prayers: buildPrayersFromTimes(todayTimes, iqomahDelayMin),
    });

    const saved = writeSettings(next);
    res.json({ ok: true, settings: saved });
  } catch (e) {
    res.status(500).json({ ok: false, error: "setup_failed", detail: String(e && e.message ? e.message : e) });
  }
});

app.post("/api/kemenag/regenerate", requireAuth, (req, res) => {
  try {
    const body = req.body || {};
    const ymd = (typeof body.ymd === "string" && /^\d{4}-\d{2}-\d{2}$/.test(body.ymd)) ? body.ymd : todayYMD();

    const cur = readSettings();
    const merged = deepMerge(DEFAULT_SETTINGS, cur);
    if (merged.prayerSource !== "kemenag_offline") {
      return res.status(400).json({ ok: false, error: "not_in_kemenag_mode" });
    }
    const times = getEquranTimesFromCache(merged, ymd);
    if (!times) return res.status(400).json({ ok: false, error: "no_cache", hint: "Belum setup / cache belum ada. Klik Setup dulu." });

    merged.prayers = buildPrayersFromTimes(times, merged.iqomahDelayMin);
    merged.kemenag.generatedYMD = ymd;

    const saved = writeSettings(merged);
    res.json({ ok: true, settings: saved });
  } catch (e) {
    res.status(500).json({ ok: false, error: "regenerate_failed", detail: String(e && e.message ? e.message : e) });
  }
});


app.post("/api/manualcalc/regenerate", requireAuth, (req, res) => {
  try {
    if (!adhan) return res.status(500).json({ ok: false, error: "adhan_missing" });

    const cur = readSettings();
    const merged = deepMerge(DEFAULT_SETTINGS, cur);
    if (merged.prayerSource !== "manual_calc_offline") {
      // boleh tetap hitung meski belum pindah mode? kita izinkan, tapi tidak menulis ke prayers kecuali mode aktif
      // Untuk simplicity: wajib mode aktif agar tidak membingungkan.
      return res.status(400).json({ ok: false, error: "not_in_manual_calc_mode" });
    }

    const tz = merged.manualCalc ? merged.manualCalc.tzOffsetMin : 0;
    const ymd = ymdWithOffset(tz);

    const { times } = calcManualOfflineTimes({ ymd, manualCalc: merged.manualCalc });
    merged.prayers = buildPrayersFromTimes(times, merged.iqomahDelayMin);
    merged.manualCalc = { ...(merged.manualCalc || {}), generatedYMD: ymd };

    const saved = writeSettings(merged);
    res.json({ ok: true, settings: saved });
  } catch (e) {
    res.status(400).json({ ok: false, error: "manualcalc_failed", detail: String(e && e.message ? e.message : e) });
  }
});


/* =========================
   STATIC FILES
========================= */
app.use(express.static(publicDir));

const PORT = process.env.PORT || 3000;

/* =========================
   ERROR HANDLER (UPLOAD LIMIT / FILETYPE)
   Multer akan melempar error sebelum masuk handler route.
   Kita ubah jadi JSON supaya frontend bisa munculin toast/popup.
========================= */
app.use((err, req, res, next) => {
  // hanya format JSON untuk endpoint API
  const isApi = typeof req.path === "string" && req.path.startsWith("/api/");
  if (!isApi) return next(err);

  // Multer: file terlalu besar
  if (err && err.code === "LIMIT_FILE_SIZE") {
    const maxBytes = getUploadMaxBytes(req.path);
    return res.status(413).json({ ok: false, error: "file_too_large", maxBytes });
  }

  // Multer: field name salah
  if (err && err.code === "LIMIT_UNEXPECTED_FILE") {
    return res.status(400).json({ ok: false, error: "unexpected_file" });
  }

  // fileFilter custom kita: invalid_*_type
  const msg = String((err && err.message) ? err.message : "");
  if (msg.startsWith("invalid_")) {
    const maxBytes = getUploadMaxBytes(req.path);
    return res.status(415).json({ ok: false, error: msg, maxBytes });
  }

  // fallback
  return res.status(500).json({ ok: false, error: "server_error", detail: msg || undefined });
});

// init NTP scheduler
scheduleNtpSync();

app.listen(PORT, "0.0.0.0", () => {
  console.log(`Server running: http://0.0.0.0:${PORT}`);
  console.log(`Display:        http://0.0.0.0:${PORT}/display`);
  console.log(`Admin:          http://0.0.0.0:${PORT}/admin`);
});
