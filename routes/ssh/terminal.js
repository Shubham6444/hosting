// routes/ssh/terminal.js
// npm install ws node-pty

const WebSocket = require("ws");
const pty = require("node-pty");
const jwt = require("jsonwebtoken");
const Vps = require("../../models/createVps");

module.exports = function attachTerminalWS(httpServer) {
  const wss = new WebSocket.Server({ noServer: true });

  // ── Upgrade handler ──────────────────────────────────────────────────────
  httpServer.on("upgrade", (req, socket, head) => {
    // ── FIX: safe URL parse (req.url is a path like /terminal-ssh?foo=bar)
    let pathname, searchParams;
    try {
      // Use a dummy base so URL() can parse a relative path
      const parsed = new URL(req.url, "http://x");
      pathname = parsed.pathname;
      searchParams = parsed.searchParams;
    } catch {
      socket.destroy();
      return;
    }

    // Only handle /terminal-ssh
    if (pathname !== "/terminal-ssh") {
      // Do NOT destroy — let other upgrade handlers (e.g. HMR) work
      return;
    }

    console.log("[terminal] upgrade request received for", pathname);

    // ── Auth ────────────────────────────────────────────────────────────────
    const token = searchParams.get("token");
    if (!token) {
      console.log("[terminal] no token — rejecting");
      socket.write("HTTP/1.1 401 Unauthorized\r\n\r\n");
      socket.destroy();
      return;
    }

    let decoded;
    try {
      decoded = jwt.verify(token, process.env.JWT_SECRET);
    } catch (err) {
      console.log("[terminal] bad token:", err.message);
      socket.write("HTTP/1.1 403 Forbidden\r\n\r\n");
      socket.destroy();
      return;
    }

    // Attach to request so connection handler can read them
    req._userId = decoded.id || decoded._id || decoded.userId;
    req._containerParam = searchParams.get("container") || "";

    console.log(
      "[terminal] auth ok, userId:",
      req._userId,
      "container:",
      req._containerParam,
    );

    wss.handleUpgrade(req, socket, head, (ws) => {
      wss.emit("connection", ws, req);
    });
  });

  // ── Connection handler ───────────────────────────────────────────────────
  wss.on("connection", async (ws, req) => {
    const userId = req._userId;
    const containerParam = req._containerParam;

    const send = (msg) => {
      if (ws.readyState === WebSocket.OPEN) ws.send(msg);
    };

    // ── 1. Find VPS ─────────────────────────────────────────────────────────
    let vps;
    try {
      if (containerParam) {
        vps = await Vps.findOne({ userId, container: containerParam });
      }
      if (!vps) {
        // fallback: latest VPS for user
        vps = await Vps.findOne({ userId }).sort({ createdAt: -1 });
      }
    } catch (err) {
      send(`\r\n\x1b[31m[DB error] ${err.message}\x1b[0m\r\n`);
      return ws.close();
    }

    if (!vps) {
      send("\r\n\x1b[31mNo VPS found for this account.\x1b[0m\r\n");
      return ws.close();
    }

    console.log("[terminal] found VPS:", vps.container);

    // ── 2. Check container is actually running ───────────────────────────────
    const { execSync } = require("child_process");
    let isRunning = false;
    try {
      const result = execSync(
        `docker inspect -f "{{.State.Running}}" ${vps.container}`,
        { timeout: 6000, stdio: ["ignore", "pipe", "ignore"] },
      )
        .toString()
        .trim();
      isRunning = result === "true";
    } catch {
      isRunning = false;
    }

    if (!isRunning) {
      send(
        `\r\n\x1b[33mContainer "${vps.container}" is not running.\x1b[0m\r\n`,
      );
      return ws.close();
    }

    send(`\r\n\x1b[36m● Connecting to \x1b[1m${vps.container}\x1b[0m\r\n\r\n`);

    // ── 3. Spawn PTY ─────────────────────────────────────────────────────────
    // Try bash first, fall back to sh
    let shell = "bash";
    let ptyProc;
    try {
      ptyProc = pty.spawn(
        "docker",
        ["exec", "-it", "-w", "/workspace", vps.container, shell],
        {
          name: "xterm-256color",
          cols: 120,
          rows: 40,
          cwd: "/",
          env: {
            ...process.env,
            TERM: "xterm-256color",
            COLORTERM: "truecolor",
          },
        },
      );
    } catch {
      shell = "sh";
      try {
        ptyProc = pty.spawn(
          "docker",
          ["exec", "-it", "-w", "/root", vps.container, shell],
          {
            name: "xterm-256color",
            cols: 120,
            rows: 40,
            cwd: "/",
            env: {
              ...process.env,
              TERM: "xterm-256color",
            },
          },
        );
      } catch (err2) {
        send(`\r\n\x1b[31m[Spawn error] ${err2.message}\x1b[0m\r\n`);
        return ws.close();
      }
    }

    console.log("[terminal] spawned docker exec with", shell);

    // ── 4. Wire PTY ↔ WebSocket ──────────────────────────────────────────────
    ptyProc.onData((data) => send(data));

    ptyProc.onExit(({ exitCode }) => {
      console.log("[terminal] PTY exited, code:", exitCode);
      send(`\r\n\x1b[33m● Session closed (exit ${exitCode})\x1b[0m\r\n`);
      if (ws.readyState === WebSocket.OPEN) ws.close();
    });

    ws.on("message", (raw) => {
      const msg = Buffer.isBuffer(raw) ? raw.toString() : raw;
      // JSON messages = resize events
      try {
        const obj = JSON.parse(msg);
        if (obj.type === "resize") {
          const c = Math.max(1, Math.min(Number(obj.cols) || 80, 400));
          const r = Math.max(1, Math.min(Number(obj.rows) || 24, 200));
          ptyProc.resize(c, r);
          return;
        }
      } catch {
        /* not JSON → plain input */
      }
      ptyProc.write(msg);
    });

    ws.on("close", () => {
      console.log("[terminal] ws closed — killing PTY");
      try {
        ptyProc.kill();
      } catch {}
    });

    ws.on("error", (err) => {
      console.error("[terminal] ws error:", err.message);
      try {
        ptyProc.kill();
      } catch {}
    });
  });

  console.log("✅ /terminal-ssh WebSocket handler attached");
};
