const express = require("express");
const fs = require("fs");
const { exec } = require("child_process");
const https = require("https");
const path = require("path");

const app = express();
app.use(express.json());

const NGINX_PATH = "/etc/nginx/sites-enabled/";
const LOG_PATH = "./userdomains/";
const VPS_FILE = "./vps.json";
const API_KEY = "supersecretkey";

// create log folder
if (!fs.existsSync(LOG_PATH)) {
  fs.mkdirSync(LOG_PATH);
}

// logger
function log(domain, msg) {
  const file = path.join(LOG_PATH, domain + ".log");
  const line = `[${new Date().toISOString()}] ${msg}\n`;
  fs.appendFileSync(file, line);
  console.log(line);
}

// run shell
function run(cmd, domain) {
  log(domain, "RUN: " + cmd);

  exec(cmd, (err, stdout, stderr) => {
    if (err) {
      log(domain, "ERROR: " + err.message);
      return;
    }

    if (stdout) log(domain, stdout);
    if (stderr) log(domain, stderr);
  });
}

// validate domain
function validDomain(d) {
  return /^[a-zA-Z0-9.-]+$/.test(d);
}

// read VPS json
function getUserPort(username) {
  const data = JSON.parse(fs.readFileSync(VPS_FILE));

  const user = data.find((u) => u.username === username);

  if (!user) return null;

  return user.port;
}

// resolve domain
function resolveDomain(username, domain) {
  if (!domain) {
    return `${username}.nginxsoft.online`;
  }

  if (domain.includes(".")) {
    return domain.toLowerCase();
  }

  return `${domain}.nginxsoft.online`;
}

//////////////////////////////////////////////////////
// DOMAIN LINK
//////////////////////////////////////////////////////

app.post("/domain_link", (req, res) => {
  if (req.headers["x-api-key"] !== API_KEY) {
    return res.status(403).json({ error: "unauthorized" });
  }

  const { username, domain } = req.body;

  if (!username) {
    return res.json({ error: "username required" });
  }

  const port = getUserPort(username);

  if (!port) {
    return res.json({ error: "user not found in vps.json" });
  }

  const finalDomain = resolveDomain(username, domain);

  if (!validDomain(finalDomain)) {
    return res.json({ error: "invalid domain" });
  }

  const file = NGINX_PATH + finalDomain + ".conf";

  if (fs.existsSync(file)) {
    return res.json({ error: "domain already linked" });
  }

  log(finalDomain, "LINK REQUEST USER: " + username + " PORT: " + port);

  const config = `
server {
    listen 80;
    server_name ${finalDomain} www.${finalDomain};

    location / {

        proxy_pass http://127.0.0.1:${port};

        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;

    }
}
`;

  fs.writeFileSync(file, config);

  log(finalDomain, "NGINX CONFIG CREATED");

  run("nginx -t && nginx -s reload", finalDomain);

  run(
    `certbot --nginx -d ${finalDomain} -d www.${finalDomain} --non-interactive --agree-tos -m ssl@server.com --redirect`,
    finalDomain,
  );

  res.json({
    status: "linked",
    domain: finalDomain,
    port: port,
  });
});

//////////////////////////////////////////////////////
// DOMAIN DELINK
//////////////////////////////////////////////////////

app.post("/domain_delink", (req, res) => {
  if (req.headers["x-api-key"] !== API_KEY) {
    return res.status(403).json({ error: "unauthorized" });
  }

  const { domain } = req.body;

  if (!domain) {
    return res.json({ error: "domain required" });
  }

  if (!validDomain(domain)) {
    return res.json({ error: "invalid domain" });
  }

  const file = NGINX_PATH + domain + ".conf";

  log(domain, "DELINK REQUEST");

  if (fs.existsSync(file)) {
    fs.unlinkSync(file);
    log(domain, "NGINX CONFIG REMOVED");
  }

  run(`certbot delete --cert-name ${domain} --non-interactive`, domain);

  run("nginx -t && nginx -s reload", domain);

  res.json({ status: "removed" });
});

//////////////////////////////////////////////////////
// HTTPS STATUS CHECK
//////////////////////////////////////////////////////

function checkHTTPS(domain, cb) {
  const req = https.get(
    {
      host: domain,
      port: 443,
      path: "/",
      timeout: 5000,
    },
    (res) => {
      if ([200, 301, 302].includes(res.statusCode)) {
        cb("ACTIVE");
      } else {
        cb("PENDING");
      }
    },
  );

  req.on("error", () => cb("PENDING"));

  req.on("timeout", () => {
    req.destroy();
    cb("TIMEOUT");
  });
}

app.get("/domain_status", (req, res) => {
  const domain = req.query.domain;

  if (!domain) {
    return res.json({ error: "domain required" });
  }

  checkHTTPS(domain, (status) => {
    res.json({
      domain,
      status,
    });
  });
});

//////////////////////////////////////////////////////

app.listen(4000, () => {
  console.log("Domain API running on port 4000");
});

// curl -X POST http://localhost:4000/domain_link \
// -H "Content-Type: application/json" \
// -H "x-api-key: supersecretkey" \
// -d '{"username":"shubham","domain":"livebaby.cloud"}'
