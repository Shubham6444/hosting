require("dotenv").config();
const express = require("express");
const Docker = require("dockerode");
const docker = new Docker({ socketPath: "/var/run/docker.sock" });
const Vps = require("../../models/createVps");
const { auth } = require("../../middleware/auth");
const {
  getFolderSize,
  formatSize,
  getContainerSize,
} = require("./storageInfo");
const router = express.Router();

// Helper: get formatted container info
async function getContainerInfo(container) {
  const inspect = await container.inspect();

  const name = inspect.Name.replace(/^\//, "");
  const status = inspect.State.Running ? "Running" : inspect.State.Status;
  const cpuCoresAllocated = (inspect.HostConfig.NanoCpus / 1e9).toFixed(2);
  const memoryMB = (inspect.HostConfig.Memory / 1024 / 1024).toFixed(2);

  const ports = [];
  if (inspect.NetworkSettings.Ports) {
    for (const [containerPort, bindings] of Object.entries(
      inspect.NetworkSettings.Ports,
    )) {
      if (bindings) {
        bindings.forEach((b) =>
          ports.push(`${b.HostIp}:${b.HostPort}->${containerPort}`),
        );
      }
    }
  }

  const formatUptime = (uptimeMs) => {
    const totalMinutes = Math.floor(uptimeMs / 1000 / 60);

    const days = Math.floor(totalMinutes / (60 * 24));
    const hours = Math.floor((totalMinutes % (60 * 24)) / 60);
    const minutes = totalMinutes % 60;

    let result = "";

    if (days) result += `${days} d `;
    if (hours) result += `${hours} h `;
    if (minutes) result += `${minutes} min`;

    return result.trim();
  };
  const startedAt = new Date(inspect.State.StartedAt);
  const uptimeMs = Date.now() - startedAt.getTime();
  const uptimeMin = formatUptime(uptimeMs);

  const createdAt = new Date(inspect.Created).toISOString();

  return {
    name,
    status,
    image: inspect.Config.Image,
    cpuCoresAllocated,
    memoryMB,

    ports,
    uptime: `${uptimeMin}`,
    createdAt,
  };
}

// Helper: get container safely by name
async function getContainerByNameSafe(name) {
  const containers = await docker.listContainers({ all: true });
  const c = containers.find((c) =>
    c.Names.some((n) => n.replace(/^\//, "") === name),
  );
  if (!c) throw new Error(`Container "${name}" not found`);
  return docker.getContainer(c.Id);
}

// List all VPS for user
router.get("/vps", auth, async (req, res) => {
  try {
    const userId = req.user.id;
    const vpsList = await Vps.find({ userId }).select("container");
    const result = [];

    for (const vps of vpsList) {
      try {
        const container = await getContainerByNameSafe(vps.container);
        const info = await getContainerInfo(container);
        result.push({
          name: info.name,
          status: info.status,
          uptime: info.uptime,
        });
      } catch {
        result.push({ name: vps.container, status: "Stopped", uptime: "0" });
      }
    }
    // console.log(result);
    res.json(result);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

router.get("/vps/:id", auth, async (req, res) => {
  try {
    const name = req.params.id;
    const userId = req.user.id;
    const isAdmin = req.user.role === "admin";

    if (!name) {
      return res.status(400).json({ error: "Invalid request" });
    }

    const query = isAdmin ? { container: name } : { container: name, userId };

    const vps = await Vps.findOne(query);

    if (!vps) {
      return res.status(404).json({ error: "VPS not found" });
    }

    //////////////////////////////////////////////////////
    // 🧠 SAFE CONTAINER INFO
    //////////////////////////////////////////////////////
    let info = {
      status: "stopped",
      uptime: 0,
    };

    try {
      const container = await getContainerByNameSafe(vps.container);

      if (container) {
        const containerInfo = await getContainerInfo(container);

        if (containerInfo) {
          info = {
            status: containerInfo.status || "stopped",
            uptime: containerInfo.uptime || 0,
          };
        }
      }
    } catch (e) {
      // 🔥 DO NOT CRASH
      console.log("Container not running:", e.message);
    }

    //////////////////////////////////////////////////////
    // 💾 SAFE STORAGE CALC
    //////////////////////////////////////////////////////
    let volumeSize = 0;
    let containerSize = 0;

    try {
      if (vps.volume) {
        volumeSize = await getFolderSize(vps.volume);
      }
    } catch (e) {
      console.log("Volume error:", e.message);
    }

    try {
      containerSize = await getContainerSize(vps.container);
    } catch (e) {
      console.log("Container size error:", e.message);
    }

    //////////////////////////////////////////////////////
    // ✅ FINAL RESPONSE
    //////////////////////////////////////////////////////
    res.json({
      id: vps._id,
      name: vps.container,
      os: vps.os,

      status: info.status, // always safe
      uptime: info.uptime, // always safe

      cpu: vps.cpu,
      ram: vps.ram,
      storage: `${formatSize(volumeSize + containerSize)} / 5 GB`,

      sshPort: vps.sshPort,
      httpPort: vps.httpPort,
      ssh: vps.ssh,
      domain: vps.domain,
      volume: vps.volume,
      createdAt: vps.createdAt,
    });
  } catch (err) {
    console.error("VPS FETCH ERROR:", err);
    res.status(500).json({ error: "Internal server error" });
  }
});

router.post("/vps/:id/:action", auth, async (req, res) => {
  try {
    const name = req.params.id;
    const action = req.params.action;
    const userId = req.user.id;
    const isAdmin = req.user.role === "admin";

    // ✅ validate
    if (!/^[a-zA-Z0-9_\-]+$/.test(name)) {
      return res.status(400).json({ error: "Invalid container name" });
    }

    if (!["start", "stop", "restart"].includes(action)) {
      return res.status(400).json({ error: "Invalid action" });
    }

    // ✅ query (admin + user support)
    const query = isAdmin ? { container: name } : { container: name, userId };

    const vps = await Vps.findOne(query);

    if (!vps) {
      return res.status(404).json({ error: "VPS not found" });
    }

    // ✅ container fetch
    const container = await getContainerByNameSafe(name);

    if (!container) {
      return res.status(404).json({
        error: "Container not found in Docker",
        container: name,
      });
    }

    let running = false;

    try {
      const data = await container.inspect();
      running = data?.State?.Running || false;
    } catch (err) {
      return res.status(500).json({
        error: "Failed to inspect container",
        details: err.message,
      });
    }

    // ✅ ACTION HANDLER
    switch (action) {
      case "start":
        if (running) {
          return res.json({ status: "already running", container: name });
        }
        await container.start();
        return res.json({ status: "started", container: name });

      case "stop":
        if (!running) {
          return res.json({ status: "already stopped", container: name });
        }
        await container.stop();
        return res.json({ status: "stopped", container: name });

      case "restart":
        await container.restart();
        return res.json({ status: "restarted", container: name });
    }
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});
module.exports = router;
