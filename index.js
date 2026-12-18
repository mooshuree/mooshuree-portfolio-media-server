const express = require("express");
const cors = require("cors");
const multer = require("multer");

const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

const PORT = process.env.PORT || 5000;
const VIDEO_DIR = process.env.VIDEO_DIR || "/root/mooshuree-portfolio/videos";
const UPLOAD_API_KEY = process.env.UPLOAD_API_KEY;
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

function requireApiKey(req, res, next) {
    if (!UPLOAD_API_KEY) {
        return res.status(503).json({ error: "Uploads are disabled: UPLOAD_API_KEY is not set" });
    }
    // Hash both sides so timingSafeEqual gets equal-length buffers.
    const hash = (value) => crypto.createHash("sha256").update(value).digest();
    if (!crypto.timingSafeEqual(hash(req.get("x-api-key") || ""), hash(UPLOAD_API_KEY))) {
        return res.status(401).json({ error: "Invalid or missing API key" });
    }
    next();
}

const app = express();

app.use(cors());
app.use("/videos", express.static(VIDEO_DIR));

app.post("/upload", requireApiKey, upload.single("video"), (req, res) => {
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
