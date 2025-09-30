import fs from "fs";
import https from "https";
import path from "path";
import express from "express";
import cors from "cors";
import helmet from "helmet";
import morgan from "morgan";
import jwt from "jsonwebtoken";
import dotenv from "dotenv";
import { fileURLToPath } from "url";
import selfsigned from "selfsigned";
import { STUDENTS, DEMO_USER } from "./students.js";

dotenv.config();

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();

// ===== Middlewares base =====
app.use(helmet());
app.use(cors());
app.use(express.json());
app.use(morgan("dev"));

// ===== Salud =====
app.get("/health", (_req, res) => res.json({ ok: true }));

// ===== Login: emite JWT =====
app.post("/login", (req, res) => {
  const { username, password } = req.body || {};
  if (!username || !password) {
    return res.status(400).json({ error: "username y password son requeridos" });
  }
  if (username !== DEMO_USER.username || password !== DEMO_USER.password) {
    return res.status(401).json({ error: "Credenciales inválidas" });
  }

  const token = jwt.sign(
    { sub: username, role: "admin" },
    process.env.JWT_SECRET,
    { expiresIn: process.env.JWT_EXPIRES_IN || "10m" }
  );

  res.json({ token, expiresIn: process.env.JWT_EXPIRES_IN || "10m" });
});

// ===== Middleware: requiere JWT =====
function requireAuth(req, res, next) {
  const auth = req.headers.authorization || "";
  const [scheme, token] = auth.split(" ");
  if (scheme !== "Bearer" || !token) {
    return res.status(401).json({ error: "Falta token Bearer" });
  }
  try {
    const payload = jwt.verify(token, process.env.JWT_SECRET);
    req.user = payload;
    next();
  } catch (_err) {
    return res.status(401).json({ error: "Token inválido o expirado" });
  }
}

// ===== Endpoint protegido =====
app.get("/api/estudiantes", requireAuth, (_req, res) => {
  res.json(STUDENTS);
});

// ===== HTTPS: asegura que existan certs y, si no, los crea =====
const certsDir = path.join(__dirname, "../certs");
const keyPath = path.join(certsDir, "key.pem");
const certPath = path.join(certsDir, "cert.pem");

function ensureCerts() {
  if (!fs.existsSync(certsDir)) fs.mkdirSync(certsDir, { recursive: true });

  const haveKey = fs.existsSync(keyPath);
  const haveCert = fs.existsSync(certPath);

  if (!haveKey || !haveCert) {
    console.log("🔐 Generando certificados autofirmados (selfsigned)...");
    const attrs = [{ name: "commonName", value: "localhost" }];
    const pems = selfsigned.generate(attrs, {
      days: 365,
      keySize: 2048,
      algorithm: "sha256"
    });
    fs.writeFileSync(keyPath, pems.private, "utf8");
    fs.writeFileSync(certPath, pems.cert, "utf8");
    console.log("✅ Certificados creados en /certs");
  }
}

ensureCerts();

const PORT = Number(process.env.PORT || 3443);
const httpsServer = https.createServer(
  { key: fs.readFileSync(keyPath), cert: fs.readFileSync(certPath) },
  app
);

httpsServer.listen(PORT, () => {
  console.log(`✅ HTTPS arriba en https://localhost:${PORT}`);
  console.log(`   Prueba:   https://localhost:${PORT}/health`);
});
