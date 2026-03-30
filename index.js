require("dotenv").config();
const express = require("express");
const http = require("http"); // ✅ FIX 1
const helmet = require("helmet");
const cors = require("cors");
const rateLimit = require("express-rate-limit");
const morgan = require("morgan");
const path = require("path");
const fs = require("fs");

const connectDB = require("./config/db");
const allRoutes = require("./routes/allRouter");
const attachTerminal = require("./routes/ssh/terminal");
const app = express();
const server = http.createServer(app); // ✅ correct usage
app.use(express.urlencoded({ extended: true }));
app.set("trust proxy", 1); // or true
const PORT = process.env.PORT || 2000;

// -----------------------------
// LOG FILE SETUP
// -----------------------------
const LOG_FILE = path.join(__dirname, "log.json");

if (!fs.existsSync(LOG_FILE)) {
  fs.writeFileSync(LOG_FILE, JSON.stringify([]));
}

// Better append (no full file read)
function appendLog(entry) {
  fs.appendFile(LOG_FILE, JSON.stringify(entry) + ",\n", (err) => {
    if (err) console.error("Log write error:", err.message);
  });
}

// -----------------------------
// MIDDLEWARE
// -----------------------------
app.use(helmet());

app.use(cors({ origin: process.env.FRONTEND_ORIGIN || "*" }));

const limiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 100,
  message: "Too many requests, try again later",
});
app.use(limiter);

app.use(express.json());

// -----------------------------
// LOGGER
// -----------------------------
app.use((req, res, next) => {
  const start = Date.now();
  const originalSend = res.send;

  res.send = function (body) {
    const duration = Date.now() - start;

    const logEntry = {
      method: req.method,
      url: req.originalUrl,
      status: res.statusCode,
      responseTime: duration,
      timestamp: new Date().toISOString(),
    };

    // appendLog(logEntry); // enable if needed

    return originalSend.call(this, body);
  };

  next();
});

app.use(morgan("dev"));

// -----------------------------
// ROUTES
// -----------------------------
app.use(allRoutes);

app.get("/", (req, res) => res.send("Welcome to the main app!"));

// 🔥 IMPORTANT: attach BEFORE listen
attachTerminal(server);

// -----------------------------
// START SERVER
// -----------------------------
connectDB()
  .then(() => {
    server.listen(PORT, () => {
      // ✅ FIX 2
      console.log(`Server running on http://localhost:${PORT}`);
    });
  })
  .catch((err) => {
    console.error("Failed to connect to DB:", err.message);
    process.exit(1);
  });
