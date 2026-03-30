require("dotenv").config();
const express = require("express");
const fs = require("fs");
const { exec } = require("child_process");
const https = require("https");
const path = require("path");
const Vps = require("../../models/createVps");
const { auth } = require("../../middleware/auth");
const dns = require("dns/promises");
const nginx = require("../../models/NginxRoute");

const router = express.Router();

const NGINX_PATH = process.env.NGINX_PATH;
const LOG_PATH = process.env.LOG_PATH;
const VPS_FILE = process.env.VPS_FILE;
const API_KEY = process.env.API_KEY;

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

// // Example usage
// (async () => {
//   const port = await getUserPort("vps_69b7d10d8140caf2fcc46113_0");
//   console.log("Returned port:", port);
// })();

// resolve domain
function resolveDomain(containerId, domain) {
  if (!domain) {
    return `${containerId}.nginxsoft.online`;
  }

  if (domain.includes(".")) {
    return domain.toLowerCase();
  }

  return `${domain}.nginxsoft.online`;
}

//////////////////////////////////////////////////////
// DOMAIN LINK
//////////////////////////////////////////////////////

async function checkDomain(domain, serverIP) {
  try {
    const addresses = await dns.resolve(domain, "A"); // get IPv4
    console.log("Domain A records:", addresses);
    return addresses.includes(serverIP);
  } catch (err) {
    console.error("DNS lookup failed:", err.message);
    return false;
  }
}

const serverIP = "72.60.202.109";
router.post("/domain_link", auth, async (req, res) => {
  // if (req.headers["x-api-key"] !== API_KEY) {
  //   return res.status(403).json({ error: "unauthorized" });
  // }

  const { containerId, domain } = req.body;
  console.log(req.body);
  if (!containerId) {
    return res.json({ error: "containerId required" });
  }

  //check dns
  const pointsToServer = await checkDomain(domain, serverIP);

  if (!pointsToServer) {
    return res.json({ status: "add_a_record" });
  }
  // Fetch VPS doc with both httpPort and domain
  const doc = await Vps.findOne({
    userId: req.user.id,
    container: containerId,
  }).select("httpPort domain");
  const port = doc.httpPort;

  if (!port) {
    return res.json({ error: "user not found in vps.json" });
  }

  const finalDomain = resolveDomain(containerId, domain);

  if (!validDomain(finalDomain)) {
    return res.json({ error: "invalid domain" });
  }

  const file = NGINX_PATH + finalDomain + ".conf";

  if (fs.existsSync(file)) {
    return res.json({ error: "domain already linked" });
  }

  log(finalDomain, "LINK REQUEST USER: " + containerId + " PORT: " + port);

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
  // Update domain in DB
  doc.domain = finalDomain;
  await doc.save();
  console.log(finalDomain, port);
  res.json({
    status: "linked",
    domain: finalDomain,
    port: port,
  });
});

//////////////////////////////////////////////////////
// DOMAIN DELINK
//////////////////////////////////////////////////////

// router.post("/domain_delink", auth, (req, res) => {
//   const { domain } = req.body;

//   if (!domain) {
//     return res.json({ error: "domain required" });
//   }

//   if (!validDomain(domain)) {
//     return res.json({ error: "invalid domain" });
//   }

//   const file = NGINX_PATH + domain + ".conf";

//   log(domain, "DELINK REQUEST");

//   if (fs.existsSync(file)) {
//     fs.unlinkSync(file);
//     log(domain, "NGINX CONFIG REMOVED");
//   }

//   run(`certbot delete --cert-name ${domain} --non-interactive`, domain);

//   run("nginx -t && nginx -s reload", domain);

//   res.json({ status: "removed" });
// });

router.post("/domain_delete", auth, async (req, res) => {
  try {
    const { container } = req.body; // ✅ FIX
    const userId = req.user.id;

    if (!container) {
      return res.status(400).json({ error: "container required" });
    }

    // ✅ find VPS
    const doc = await Vps.findOne({ userId, container });

    if (!doc) {
      return res.status(404).json({ error: "VPS not found" });
    }

    if (!doc.domain) {
      return res.status(400).json({ error: "No domain linked" });
    }

    const domain = doc.domain; // ✅ FIX
    if (!validDomain(domain)) {
      return res.status(400).json({ error: "invalid domain" });
    }

    const file = path.join(NGINX_PATH, domain + ".conf");

    log(domain, "DELINK REQUEST");

    // ✅ Remove domain from DB
    doc.domain = null;
    await doc.save();
    log(domain, "DOMAIN REMOVED FROM DB");

    // ✅ Remove Nginx config (async)
    if (fs.existsSync(file)) {
      await fs.promises.unlink(file);
      log(domain, "NGINX CONFIG REMOVED");
    } else {
      log(domain, "NGINX CONFIG FILE NOT FOUND");
    }

    // ✅ Remove SSL cert
    run(`certbot delete --cert-name ${domain} --non-interactive`, domain);

    // ✅ Reload Nginx
    run("nginx -t && nginx -s reload", domain);

    res.json({
      status: "removed",
      domain,
    });
  } catch (err) {
    console.error("Error delinking domain:", err.message);

    res.status(500).json({
      error: "Internal server error",
    });
  }
});
function execPromise(cmd) {
  return new Promise((resolve, reject) => {
    exec(cmd, (err, stdout, stderr) => {
      if (err) return reject(stderr || err.message);
      resolve(stdout.trim());
    });
  });
}

router.post("/delete_vps/:id", auth, async (req, res) => {
  try {
    const userId = req.user.id;
    const id = req.params.id;

    let vps;

    // detect if Mongo ObjectId
    if (/^[0-9a-fA-F]{24}$/.test(id)) {
      vps = await Vps.findOne({ _id: id, userId });
    } else {
      vps = await Vps.findOne({ container: id, userId });
    }

    if (!vps) {
      return res.status(404).json({ error: "VPS not found" });
    }

    const { container, network, volume, domain } = vps;

    //////////////////////////////////////////////////////
    // 🔥 STEP 1: DOMAIN + NGINX CONFIG DELETE (FIRST)
    //////////////////////////////////////////////////////
    if (domain && validDomain(domain)) {
      const file = path.join(NGINX_PATH, domain + ".conf");

      log(domain, "AUTO DELETE (VPS DELETE)");

      if (fs.existsSync(file)) {
        await fs.promises.unlink(file);
        log(domain, "NGINX CONFIG REMOVED");
      } else {
        log(domain, "NGINX CONFIG NOT FOUND");
      }

      // ❌ NO SSL DELETE (as per your requirement)

      // reload nginx
      run("nginx -t && nginx -s reload", domain);
    }

    //////////////////////////////////////////////////////
    // STEP 2: REMOVE DOCKER CONTAINER
    //////////////////////////////////////////////////////
    await execPromise(`docker rm -f ${container}`).catch(() => {});

    //////////////////////////////////////////////////////
    // STEP 3: REMOVE NETWORK (if unused)
    //////////////////////////////////////////////////////
    const count = await Vps.countDocuments({ network });
    if (count <= 1) {
      await execPromise(`docker network rm ${network}`).catch(() => {});
    }

    //////////////////////////////////////////////////////
    // STEP 4: REMOVE VOLUME
    //////////////////////////////////////////////////////
    if (volume) {
      await execPromise(`sudo rm -rf ${volume}`).catch(() => {});
    }

    //////////////////////////////////////////////////////
    // STEP 5: DELETE NGINX ROUTES (DB)
    //////////////////////////////////////////////////////
    const deletedNginx = await nginx.deleteMany({ userId, container });
    console.log(
      `🧹 Deleted ${deletedNginx.deletedCount} nginx routes for container: ${container}`,
    );

    //////////////////////////////////////////////////////
    // STEP 6: DELETE VPS RECORD
    //////////////////////////////////////////////////////
    await Vps.deleteOne({ _id: vps._id });

    res.json({
      status: "VPS DELETED",
      container,
      domainRemoved: domain || null,
      nginxRoutesDeleted: deletedNginx.deletedCount,
    });
  } catch (err) {
    console.error("DELETE VPS ERROR:", err);
    res.status(500).json({
      error: "Delete failed",
      detail: err.message,
    });
  }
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

router.get("/domain_status", (req, res) => {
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

// curl -X POST http://localhost:4000/domain_link \
// -H "Content-Type: application/json" \
// -H "x-api-key: supersecretkey" \
// -d '{"username":"shubham","domain":"livebaby.cloud"}'

module.exports = router;
