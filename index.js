const express = require("express");
const cors = require("cors");
const multer = require("multer");

const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

const PORT = process.env.PORT || 5000;
const VIDEO_DIR = process.env.VIDEO_DIR || "/root/mooshuree-portfolio/videos";
const UPLOAD_API_KEY = process.env.UPLOAD_API_KEY;
const UPLOAD_SIGNING_SECRET = process.env.UPLOAD_SIGNING_SECRET;
// Comma-separated list of browser origins allowed to upload directly, e.g.
// "https://your-app.vercel.app,http://localhost:3000"
const ALLOWED_ORIGINS = (process.env.ALLOWED_ORIGINS || "")
    .split(",")
    .map((origin) => origin.trim().replace(/\/+$/, ""))
    .filter(Boolean);
const PUBLIC_BASE_URL = process.env.PUBLIC_BASE_URL;
const MAX_UPLOAD_MB = Number(process.env.MAX_UPLOAD_MB) || 500;

// Files are served by extension, so only allow video ones.
const ALLOWED_EXTENSIONS = [".mp4", ".webm", ".mov", ".m4v", ".ogv", ".mkv"];

const upload = multer({
    storage: multer.diskStorage({
        destination: VIDEO_DIR,
        filename: (req, file, cb) => {
            const ext = path.extname(file.originalname).toLowerCase();
            cb(null, crypto.randomUUID() + ext);
        },
    }),
    limits: { fileSize: MAX_UPLOAD_MB * 1024 * 1024, files: 1 },
    fileFilter: (req, file, cb) => {
        const ext = path.extname(file.originalname).toLowerCase();
        if (file.mimetype.startsWith("video/") && ALLOWED_EXTENSIONS.includes(ext)) {
            return cb(null, true);
        }
        const error = new Error(`Only video files are allowed (${ALLOWED_EXTENSIONS.join(", ")})`);
        error.status = 415;
        cb(error);
    },
});

// Hash both sides so timingSafeEqual always gets equal-length buffers.
function safeEqual(a, b) {
    const hash = (value) => crypto.createHash("sha256").update(String(value)).digest();
    return crypto.timingSafeEqual(hash(a), hash(b));
}

// An upload token looks like "<expiry in unix seconds>.<hex HMAC-SHA256 of the expiry>",
// signed by the app backend with UPLOAD_SIGNING_SECRET.
function isValidUploadToken(token) {
    if (!UPLOAD_SIGNING_SECRET || !token) return false;
    const [expires, signature, ...rest] = String(token).split(".");
    if (!expires || !signature || rest.length) return false;
    if (!/^\d+$/.test(expires) || Number(expires) <= Date.now() / 1000) return false;
    const expected = crypto.createHmac("sha256", UPLOAD_SIGNING_SECRET).update(expires).digest("hex");
    return safeEqual(signature, expected);
}

// Accepts either the server-to-server API key (x-api-key) or a short-lived
// signed token from the browser (x-upload-token).
function requireKeyOrToken(req, res, next) {
    if (!UPLOAD_API_KEY && !UPLOAD_SIGNING_SECRET) {
        return res.status(503).json({ error: "Uploads are disabled: set UPLOAD_API_KEY or UPLOAD_SIGNING_SECRET" });
    }
    const apiKey = req.get("x-api-key");
    if (UPLOAD_API_KEY && apiKey && safeEqual(apiKey, UPLOAD_API_KEY)) return next();
    if (isValidUploadToken(req.get("x-upload-token"))) return next();
    res.status(401).json({ error: "Invalid, expired or missing upload credentials" });
}

const app = express();

// Videos are public, so any site may load them.
app.use("/videos", cors(), express.static(VIDEO_DIR));

// Only the listed frontends may upload from the browser. This must run
// before the auth check so preflight (OPTIONS) requests succeed.
const uploadCors = cors({
    origin: ALLOWED_ORIGINS,
    methods: ["POST"],
    allowedHeaders: ["x-upload-token", "x-api-key"],
    maxAge: 600,
});
app.options("/upload", uploadCors);

app.post("/upload", uploadCors, requireKeyOrToken, upload.single("video"), (req, res) => {
    if (!req.file) {
        return res.status(400).json({ error: 'Send the file as multipart/form-data in the "video" field' });
    }
    const baseUrl = (PUBLIC_BASE_URL || `${req.protocol}://${req.get("host")}`).replace(/\/+$/, "");
    res.status(201).json({ url: `${baseUrl}/videos/${req.file.filename}` });
});

app.use((error, req, res, next) => {
    if (res.headersSent) return next(error);
    if (error instanceof multer.MulterError) {
        const status = error.code === "LIMIT_FILE_SIZE" ? 413 : 400;
        return res.status(status).json({ error: error.message });
    }
    const status = error.status || 500;
    if (status >= 500) console.error(error);
    res.status(status).json({ error: status >= 500 ? "Upload failed" : error.message });
});

fs.mkdirSync(VIDEO_DIR, { recursive: true });

app.listen(PORT, () => {
    console.log(`Media server running on port ${PORT}`);
});
