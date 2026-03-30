// const express = require("express");
// const router = express.Router();
// const { auth } = require("../../middleware/auth");
// const { execSync } = require("child_process");
// const mongoose = require("mongoose");
// const nginx = require("../../models/NginxRoute");

// // ✅ Apply auth ONCE at router level
// router.use(auth);

// // ✅ validate container
// function isValidContainer(name) {
//   return /^[a-zA-Z0-9_.-]+$/.test(name);
// }

// // ✅ normalize route
// // function normalizeRoute(route) {
// //   if (!route) return "/";
// //   route = route.trim();
// //   if (!route.startsWith("/")) route = "/" + route + "/";
// //   if (route.length > 1 && route.endsWith("/")) {
// //     route = route.slice(0, -1);
// //   }
// //   return route;
// // }
// function normalizeRoute(route) {
//   if (!route) return "/";

//   route = route.trim();

//   const hadLeadingSlash = route.startsWith("/");

//   // Add starting slash if missing
//   if (!hadLeadingSlash) {
//     route = "/" + route;
//   }

//   // Clean multiple slashes
//   route = route.replace(/\/+/g, "/");

//   // If originally no leading slash → force trailing slash
//   if (!hadLeadingSlash) {
//     if (route !== "/" && !route.endsWith("/")) {
//       route += "/";
//     }
//   }

//   return route;
// }

// function buildFullConfig(routes) {
//   console.log("🔍 buildFullConfig routes:", JSON.stringify(routes, null, 2));

//   const routeMap = {};

//   routes.forEach((r) => {
//     const route = normalizeRoute(r.route);

//     // ❌ prevent duplicate overwrite
//     if (routeMap[route]) {
//       throw new Error(`Route conflict: ${route} already exists`);
//     }

//     routeMap[route] = { ...r, route };
//   });

//   let uniqueRoutes = Object.values(routeMap);

//   // ✅ ensure "/" always last
//   uniqueRoutes.sort((a, b) => {
//     if (a.route === "/") return 1;
//     if (b.route === "/") return -1;
//     return b.route.length - a.route.length;
//   });

//   const locationBlocks = uniqueRoutes
//     .map((r) => {
//       console.log(
//         `  → type=${r.type} route=${r.route} port=${r.port} dir=${r.dir}`,
//       );

//       // =========================
//       // BACKEND (proxy)
//       // =========================
//       if (r.type === "backend") {
//         const proxyPass = r.route.endsWith("/")
//           ? `http://localhost:${r.port}/`
//           : `http://localhost:${r.port}`;

//         return `
//     location ${r.route} {
//         proxy_pass ${proxyPass};
//         proxy_http_version 1.1;
//         proxy_set_header Upgrade $http_upgrade;
//         proxy_set_header Connection "upgrade";
//         proxy_set_header Host $host;
//         proxy_cache_bypass $http_upgrade;
//     }`;
//       }

//       // =========================
//       // UI (static)
//       // =========================
//       if (r.type === "ui") {
//         if (!r.dir) return "";

//         // 🔒 security: restrict path
//         if (!r.dir.startsWith("/workspace/")) {
//           throw new Error(`Invalid dir path: ${r.dir}`);
//         }

//         // ROOT path
//         if (r.route === "/") {
//           return `
//     location / {
//         root ${r.dir};
//         index index.html;
//         try_files $uri $uri/ /index.html;
//     }`;
//         }

//         // SUB path → use alias
//         return `
//     location ${r.route} {
//         alias ${r.dir}/;
//         index index.html;
//         try_files $uri $uri/ /index.html;
//     }`;
//       }

//       return "";
//     })
//     .filter(Boolean)
//     .join("\n");

//   return `server {
//     listen 80 default_server;
//     server_name _;

// ${locationBlocks}
// }
// `;
// }
// // ✅ build nginx config
// // function buildFullConfig(routes) {
// //   console.log("🔍 buildFullConfig routes:", JSON.stringify(routes, null, 2));

// //   const routeMap = {};
// //   routes.forEach((r) => {
// //     const route = normalizeRoute(r.route);
// //     routeMap[route] = { ...r, route };
// //   });

// //   const uniqueRoutes = Object.values(routeMap);
// //   uniqueRoutes.sort((a, b) => b.route.length - a.route.length);

// //   const locationBlocks = uniqueRoutes
// //     .map((r) => {
// //       console.log(
// //         `  → type=${r.type} route=${r.route} port=${r.port} dir=${r.dir}`,
// //       );

// //       if (r.type === "backend") {
// //         return `
// //     location ${r.route} {
// //         proxy_pass http://localhost:${r.port}/;
// //         proxy_http_version 1.1;
// //         proxy_set_header Upgrade $http_upgrade;
// //         proxy_set_header Connection 'upgrade';
// //         proxy_set_header Host $host;
// //         proxy_cache_bypass $http_upgrade;
// //     }`;
// //       }

// //       if (r.type === "ui") {
// //         if (!r.dir) return "";
// //         return `
// //     location ${r.route} {
// //         root ${r.dir}/;
// //         index index.html;
// //         try_files $uri $uri/ /index.html;
// //     }`;
// //       }

// //       return "";
// //     })
// //     .filter(Boolean)
// //     .join("\n");

// //   return `server {
// //     listen 80;
// //     server_name _;

// // ${locationBlocks}
// // }
// // `;
// // }

// // ✅ APPLY CONFIG TO CONTAINER
// function applyNginx(containerId, config) {
//   try {
//     const escaped = config.replace(/'/g, `'\\''`);
//     execSync(
//       `docker exec ${containerId} sh -c 'echo '"'"'${escaped}'"'"' > /etc/nginx/sites-available/default'`,
//       { stdio: "pipe" },
//     );
//     execSync(`docker exec ${containerId} nginx -t`, { stdio: "pipe" });
//     execSync(`docker exec ${containerId} nginx -s reload`, { stdio: "pipe" });
//     console.log(`✅ Nginx reloaded for container: ${containerId}`);
//   } catch (err) {
//     const stderr = err.stderr?.toString() || "";
//     console.error(`❌ applyNginx failed:`, stderr || err.message);
//     throw new Error(`Nginx apply failed: ${stderr || err.message}`);
//   }
// }

// // ─────────────────────────────────────────────
// // CREATE / UPDATE (UPSERT)
// // ─────────────────────────────────────────────

// router.post("/nginx/add", async (req, res) => {
//   try {
//     let { type, route, port, dir, containerId } = req.body;
//     const userId = req.user.id;

//     console.log("📥 /nginx/add body:", req.body);
//     console.log("👤 userId:", userId);

//     // -----------------------------
//     // Check if Nginx exists inside container
//     // -----------------------------

//     try {
//       // Check if Nginx exists in the container
//       execSync(`docker exec ${containerId} test -f /etc/nginx/nginx.conf`);
//       console.log("✅ Nginx exists in container");
//     } catch (err) {
//       return res.json({ success: false, msg: "apt install nginx -y && nginx" });
//     }

//     // Ensure Nginx is started
//     try {
//       // This will start Nginx if not running; won't fail if already running
//       execSync(`docker exec ${containerId} sh -c "nginx || true"`, {
//         stdio: "inherit",
//       });
//       console.log("✅ Nginx started successfully");
//     } catch (startErr) {
//       console.error("❌ Failed to start Nginx:", startErr);
//       return res
//         .status(500)
//         .json({ error: "Failed to start Nginx in container" });
//     }

//     if (!type || !route || !containerId) {
//       return res.status(400).json({
//         error: "Missing fields: type, route, containerId are required",
//       });
//     }

//     if (!["backend", "ui"].includes(type)) {
//       return res.status(400).json({ error: "type must be 'backend' or 'ui'" });
//     }

//     if (type === "backend" && (!port || port < 1 || port > 65535)) {
//       return res
//         .status(400)
//         .json({ error: "Valid port (1-65535) is required for backend type" });
//     }

//     if (type === "ui" && (!dir || !dir.trim())) {
//       return res.status(400).json({ error: "dir is required for ui type" });
//     }

//     if (!isValidContainer(containerId)) {
//       return res.status(400).json({ error: "Invalid containerId" });
//     }

//     route = normalizeRoute(route);

//     await nginx.findOneAndUpdate(
//       { userId, container: containerId, route },
//       {
//         $set: {
//           type,
//           port: type === "backend" ? port : undefined,
//           dir: type === "ui" ? dir : undefined,
//         },
//       },
//       {
//         upsert: true,
//         returnDocument: "after",
//         runValidators: true,
//         setDefaultsOnInsert: true,
//       },
//     );

//     // ✅ FIX: .lean() returns plain JS objects so spread works correctly
//     const routes = await nginx.find({ userId, container: containerId }).lean();
//     console.log(`📋 Total routes for container: ${routes.length}`);

//     const config = buildFullConfig(routes);
//     console.log("📝 Generated nginx config:\n", config);

//     applyNginx(containerId, config);

//     res.json({ success: true, message: "Route added/updated" });
//   } catch (err) {
//     console.error("❌ /nginx/add error:", err.message);
//     res.status(500).json({
//       error: err.message,
//       details: err.stderr?.toString(),
//     });
//   }
// });

// // ─────────────────────────────────────────────
// // DELETE SINGLE ROUTE
// // ─────────────────────────────────────────────
// router.delete("/nginx/:id", async (req, res) => {
//   try {
//     const userId = req.user.id;
//     const { id } = req.params;

//     if (!mongoose.Types.ObjectId.isValid(id)) {
//       return res.status(400).json({ error: "Invalid ID" });
//     }

//     const route = await nginx.findOne({ _id: id, userId });
//     if (!route)
//       return res.status(404).json({ error: "Route not found or unauthorized" });

//     const containerId = route.container;
//     await route.deleteOne();

//     // ✅ FIX: .lean() here too
//     const routes = await nginx.find({ userId, container: containerId }).lean();
//     const config = buildFullConfig(routes);
//     applyNginx(containerId, config);

//     res.json({ success: true, message: "Route deleted" });
//   } catch (err) {
//     console.error("❌ /nginx/:id delete error:", err.message);
//     res.status(500).json({
//       error: err.message,
//       details: err.stderr?.toString(),
//     });
//   }
// });

// // ─────────────────────────────────────────────
// // GET ALL ROUTES
// // ─────────────────────────────────────────────
// router.get("/nginx", async (req, res) => {
//   try {
//     const userId = req.user.id;
//     const { containerId } = req.query;

//     const filter = { userId };
//     if (containerId) filter.container = containerId;

//     const routes = await nginx.find(filter).lean().sort({ route: 1 });
//     res.json({ routes });
//   } catch (err) {
//     console.error("❌ /nginx get error:", err.message);
//     res.status(500).json({ error: err.message });
//   }
// });

// module.exports = router;

const express = require("express");
const router = express.Router();
const { auth } = require("../../middleware/auth");
const { execSync } = require("child_process");
const mongoose = require("mongoose");
const path = require("path");
const nginx = require("../../models/NginxRoute");

router.use(auth);

// ✅ validate container
function isValidContainer(name) {
  return /^[a-zA-Z0-9_.-]+$/.test(name);
}

// ✅ normalize route
function normalizeRoute(route) {
  if (!route) return "/";

  route = route.trim();

  const hadLeadingSlash = route.startsWith("/");

  if (!hadLeadingSlash) route = "/" + route;

  route = route.replace(/\/+/g, "/");

  if (!hadLeadingSlash && route !== "/" && !route.endsWith("/")) {
    route += "/";
  }

  return route;
}

// ✅ secure workspace path
function isValidWorkspacePath(dir) {
  const normalized = path.posix.normalize(dir);

  return normalized === "/workspace" || normalized.startsWith("/workspace/");
}

// ✅ build nginx config
function buildFullConfig(routes) {
  const routeMap = {};

  routes.forEach((r) => {
    const route = normalizeRoute(r.route);

    if (routeMap[route]) {
      throw new Error(`Route conflict: ${route}`);
    }

    routeMap[route] = { ...r, route };
  });

  const uniqueRoutes = Object.values(routeMap);

  // "/" always last
  uniqueRoutes.sort((a, b) => {
    if (a.route === "/") return 1;
    if (b.route === "/") return -1;
    return b.route.length - a.route.length;
  });

  const locationBlocks = uniqueRoutes
    .map((r) => {
      // =========================
      // BACKEND
      // =========================
      if (r.type === "backend") {
        const proxyPass = r.route.endsWith("/")
          ? `http://localhost:${r.port}/`
          : `http://localhost:${r.port}`;

        return `
    location ${r.route} {
        proxy_pass ${proxyPass};
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host $host;
        proxy_cache_bypass $http_upgrade;
    }`;
      }

      // =========================
      // UI (STATIC)
      // =========================
      if (r.type === "ui") {
        if (!r.dir) return "";

        if (!isValidWorkspacePath(r.dir)) {
          throw new Error(`Invalid dir path: ${r.dir}`);
        }

        // ROOT
        if (r.route === "/") {
          return `
    location / {
        root ${r.dir};
        index index.html;
        try_files $uri $uri/ =404;
    }`;
        }

        // SUB PATH (IMPORTANT FIX)
        const routePath = r.route.endsWith("/") ? r.route : r.route + "/";

        return `
    location ${routePath} {
        alias ${r.dir}/;
        index index.html;
        try_files $uri $uri/ /index.html;
    }`;
      }

      return "";
    })
    .filter(Boolean)
    .join("\n");

  return `server {
    listen 80 default_server;
    server_name _;

${locationBlocks}
}`;
}

// ✅ apply nginx config
function applyNginx(containerId, config) {
  try {
    const escaped = config.replace(/'/g, `'\\''`);

    execSync(
      `docker exec ${containerId} sh -c 'echo '"'"'${escaped}'"'"' > /etc/nginx/sites-available/default'`,
      { stdio: "pipe" },
    );

    execSync(`docker exec ${containerId} nginx -t`, { stdio: "pipe" });
    execSync(`docker exec ${containerId} nginx -s reload`, {
      stdio: "pipe",
    });

    console.log(`✅ Nginx applied: ${containerId}`);
  } catch (err) {
    const stderr = err.stderr?.toString() || "";
    throw new Error(stderr || err.message);
  }
}

// ─────────────────────────────
// ADD / UPDATE ROUTE
// ─────────────────────────────
router.post("/nginx/add", async (req, res) => {
  try {
    let { type, route, port, dir, containerId } = req.body;
    const userId = req.user.id;

    if (!type || !route || !containerId) {
      return res.status(400).json({ error: "Missing required fields" });
    }

    if (!["backend", "ui"].includes(type)) {
      return res.status(400).json({ error: "Invalid type" });
    }

    if (type === "backend" && (!port || port < 1 || port > 65535)) {
      return res.status(400).json({ error: "Invalid port" });
    }

    if (type === "ui" && (!dir || !dir.trim())) {
      return res.status(400).json({ error: "dir required" });
    }

    if (!isValidContainer(containerId)) {
      return res.status(400).json({ error: "Invalid containerId" });
    }

    route = normalizeRoute(route);

    await nginx.findOneAndUpdate(
      { userId, container: containerId, route },
      {
        $set: {
          type,
          port: type === "backend" ? port : undefined,
          dir: type === "ui" ? dir : undefined,
        },
      },
      { upsert: true, new: true },
    );

    const routes = await nginx.find({ userId, container: containerId }).lean();

    const config = buildFullConfig(routes);

    applyNginx(containerId, config);

    res.json({ success: true });
  } catch (err) {
    console.error("❌ ADD ERROR:", err.message);
    res.status(500).json({ error: err.message });
  }
});

// ─────────────────────────────
// DELETE ROUTE
// ─────────────────────────────
router.delete("/nginx/:id", async (req, res) => {
  try {
    const userId = req.user.id;
    const { id } = req.params;

    if (!mongoose.Types.ObjectId.isValid(id)) {
      return res.status(400).json({ error: "Invalid ID" });
    }

    const route = await nginx.findOne({ _id: id, userId });

    if (!route) {
      return res.status(404).json({ error: "Not found" });
    }

    const containerId = route.container;

    await route.deleteOne();

    const routes = await nginx.find({ userId, container: containerId }).lean();

    const config = buildFullConfig(routes);

    applyNginx(containerId, config);

    res.json({ success: true });
  } catch (err) {
    console.error("❌ DELETE ERROR:", err.message);
    res.status(500).json({ error: err.message });
  }
});

// ─────────────────────────────
// GET ROUTES
// ─────────────────────────────
router.get("/nginx", async (req, res) => {
  try {
    const userId = req.user.id;
    const { containerId } = req.query;

    const filter = { userId };
    if (containerId) filter.container = containerId;

    const routes = await nginx.find(filter).lean();

    res.json({ routes });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

module.exports = router;
