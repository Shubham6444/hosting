require("dotenv").config();

const express = require("express");
const { exec } = require("child_process");
const fs = require("fs");
const net = require("net");
const path = require("path");
const router = express.Router();

const Vps = require("../../models/createVps");
const User = require("../../models/User");
const nginx = require("../../models/NginxRoute");

const { auth } = require("../../middleware/auth");
// const { count } = require("console");

const DATA_FILE = process.env.VPS_FILE;
const VPS_DIR = process.env.VPS_DIR;

if (!fs.existsSync(VPS_DIR)) fs.mkdirSync(VPS_DIR, { recursive: true });

function getFreePort(min = 30000, max = 40000) {
  return new Promise((resolve) => {
    function tryPort() {
      const port = Math.floor(Math.random() * (max - min)) + min;

      const server = net.createServer();

      server.once("error", () => {
        // port busy → retry
        tryPort();
      });

      server.once("listening", () => {
        server.close(() => resolve(port));
      });

      server.listen(port, "0.0.0.0");
    }

    tryPort();
  });
}

function execPromise(cmd) {
  return new Promise((resolve, reject) => {
    exec(cmd, (err, stdout, stderr) => {
      if (err) return reject(stderr || err.message);
      resolve(stdout.trim());
    });
  });
}

async function runVps(cmd, containerName) {
  const id = await execPromise(cmd);

  const running = await execPromise(
    `docker inspect -f '{{.State.Running}}' ${containerName}`,
  );

  if (running.trim() !== "true") {
    await execPromise(`docker rm -f ${containerName}`);
    throw new Error("Container failed → removed");
  }

  return id;
}
// fun();

router.post("/create_vps", auth, async (req, res) => {
  try {
    const { network, password, os } = req.body;

    const userId = req.user.id;
    if (!password) {
      return res.json({ error: "password required" });
    }

    const userVps = await Vps.find({ userId }).select("container");
    const userinfo = await User.findById(userId);

    const limit = userinfo.purchasedCount;

    if (userVps.length >= limit) {
      return res.json({
        message: "You reached VPS limit",
      });
    }

    // get used indexes
    const usedIndexes = userVps.map((v) => {
      const parts = v.container.split("_");
      return parseInt(parts[parts.length - 1]);
    });

    // find free index
    let index = 0;
    while (usedIndexes.includes(index)) {
      index++;
    }
    const sshPort = await getFreePort();
    const httpPort = await getFreePort();
    const containerName = `vps_${userId}_${index}`;
    // const networkName = `${username}_network`;
    const networkName = network || `${userId}_network`;

    // const userVolume = path.join(VPS_DIR, username);
    const userVolume = path.join(VPS_DIR, userId, `vps${index}`);
    const rootVolume = path.join(VPS_DIR, userId, `root_snapshot`);
    if (!fs.existsSync(userVolume)) {
      fs.mkdirSync(userVolume, { recursive: true });
    }

    // exec(`docker network create ${networkName}`, () => {});
    await execPromise(`docker network inspect ${networkName}`).catch(() =>
      execPromise(`docker network create ${networkName}`),
    );
    let image = "secure-vps";

    if (os === "debian") image = "debian";
    if (os === "alpine") image = "alpine";
    const cmd = `
docker run -d \
--name ${containerName} \
--hostname ubantu \
--network ${networkName} \
-p ${sshPort}:22 \
-p ${httpPort}:80 \
-v ${userVolume}:/workspace \
--cpus="0.2" \
--memory="500m" \
--restart unless-stopped \
${image} \
bash -c "
echo root:${password} | chpasswd && 
mkdir -p /var/run/sshd && 
nginx && 
/usr/sbin/sshd -D
"
`;

    await runVps(cmd, containerName);

    const vps = new Vps({
      userId,
      // password,
      os: os || "ubuntu",
      container: containerName,
      network: networkName,
      sshPort,
      httpPort,
      ram: "500mb",
      cpu: "0.2",
      volume: userVolume,
      ssh: `ssh root@72.60.202.109 -p ${sshPort}`,
    });
    await vps.save();
    res.json({
      status: "VPS CREATED",
      ssh: `ssh root@72.60.202.109 -p ${sshPort}`,

      password,
    });
  } catch (e) {
    res.json({ error: e.message });
  }
});
// LIST VPS
router.get("/uservps", auth, async (req, res) => {
  try {
    const userId = req.user.id;

    const vpsList = await Vps.find({ userId }).select("-__v");

    res.json({
      count: vpsList.length,
      vps: vpsList,
    });
  } catch (err) {
    res.status(500).json({
      error: "Failed to fetch VPS",
      detail: err.message,
    });
  }
});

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

    const { container, network, volume } = vps;

    // remove docker container
    await execPromise(`docker rm -f ${container}`).catch(() => {});

    // remove network if last VPS using it
    const count = await Vps.countDocuments({ network });
    if (count <= 1) {
      await execPromise(`docker network rm ${network}`).catch(() => {});
    }

    // remove volume folder safely
    if (volume) {
      await execPromise(`sudo rm -rf ${volume}`).catch(() => {});
    }

    // ✅ DELETE all nginx routes for this container only (other containers untouched)
    const deletedNginx = await nginx.deleteMany({ userId, container });
    console.log(
      `🧹 Deleted ${deletedNginx.deletedCount} nginx routes for container: ${container}`,
    );

    // remove VPS database record
    await Vps.deleteOne({ _id: vps._id });

    res.json({
      status: "VPS DELETED",
      container,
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

module.exports = router;
