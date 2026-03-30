// routes/admin/admin.js
const express = require("express");
const User = require("../../models/User");
const Vps = require("../../models/createVps");
const Network = require("../../models/network");
const Mongo = require("../../models/mongo");
const Sql = require("../../models/mysql");
const NginxConf = require("../../models/NginxRoute");
const { auth, admin } = require("../../middleware/auth");

const router = express.Router();

// ─── Helper: counts for one user ─────────────────────────────────────────────
async function getUserCounts(userId) {
  const [vps, network, mongo, sql, nginx] = await Promise.all([
    Vps.countDocuments({ userId }),
    Network.countDocuments({ userId }),
    Mongo.countDocuments({ userId }),
    Sql.countDocuments({ userId }),
    NginxConf.countDocuments({ userId }),
  ]);
  return { vps, network, mongo, sql, nginx };
}

// ═══════════════════════════════════════════════════════════════════
// GET /admin/users — all users with resource counts
// ═══════════════════════════════════════════════════════════════════
router.get("/admin/users", auth, admin, async (req, res) => {
  try {
    const users = await User.find()
      .select(
        "fullName email mobile purchasedCount plan role emailVerified devices createdAt",
      )
      .lean();

    // Fetch counts for all users in parallel
    const withCounts = await Promise.all(
      users.map(async (user) => {
        const counts = await getUserCounts(user._id);
        return {
          _id: user._id,
          fullName: user.fullName,
          email: user.email,
          mobile: user.mobile,
          purchasedCount: user.purchasedCount,
          plan: user.plan,
          role: user.role,
          emailVerified: user.emailVerified,
          passkeyEnabled: user.devices?.length > 0,
          createdAt: user.createdAt,
          counts, // { vps, network, mongo, sql, nginx }
        };
      }),
    );

    res.json({ count: withCounts.length, users: withCounts });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ═══════════════════════════════════════════════════════════════════
// GET /admin/stats — platform-wide totals
// ═══════════════════════════════════════════════════════════════════
router.get("/admin/stats", auth, admin, async (req, res) => {
  try {
    const [users, vps, networks, mongoDbs, sqlDbs, nginxRoutes] =
      await Promise.all([
        User.countDocuments(),
        Vps.countDocuments(),
        Network.countDocuments(),
        Mongo.countDocuments(),
        Sql.countDocuments(),
        NginxConf.countDocuments(),
      ]);
    const runningVps = await Vps.countDocuments({ status: "running" });
    res.json({
      users,
      vps,
      runningVps,
      networks,
      mongoDbs,
      sqlDbs,
      nginxRoutes,
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ═══════════════════════════════════════════════════════════════════
// GET /admin/vps/:userId — all VPS of a user
// ═══════════════════════════════════════════════════════════════════
router.get("/admin/vps/:id", auth, admin, async (req, res) => {
  try {
    const vpsList = await Vps.find({ userId: req.params.id }).lean();
    res.json({ count: vpsList.length, vps: vpsList });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ═══════════════════════════════════════════════════════════════════
// GET /admin/network/:userId — all networks of a user
// ═══════════════════════════════════════════════════════════════════
router.get("/admin/network/:id", auth, admin, async (req, res) => {
  try {
    const nets = await Network.find({ userId: req.params.id }).lean();
    res.json({ count: nets.length, networks: nets });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ═══════════════════════════════════════════════════════════════════
// GET /admin/mongo/:userId — all MongoDB DBs of a user
// ═══════════════════════════════════════════════════════════════════
router.get("/admin/mongo/:id", auth, admin, async (req, res) => {
  try {
    const dbs = await Mongo.find({ userId: req.params.id })
      .select("-password") // never expose passwords
      .lean();
    res.json({ count: dbs.length, databases: dbs });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ═══════════════════════════════════════════════════════════════════
// GET /admin/sql/:userId — all MySQL DBs of a user
// ═══════════════════════════════════════════════════════════════════
router.get("/admin/sql/:id", auth, admin, async (req, res) => {
  try {
    const dbs = await Sql.find({ userId: req.params.id })
      .select("-password")
      .lean();
    res.json({ count: dbs.length, databases: dbs });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ═══════════════════════════════════════════════════════════════════
// GET /admin/nginx/:userId — all Nginx routes of a user
// ═══════════════════════════════════════════════════════════════════
router.get("/admin/nginx/:id", auth, admin, async (req, res) => {
  try {
    const routes = await NginxConf.find({ userId: req.params.id }).lean();
    res.json({ count: routes.length, routes });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ═══════════════════════════════════════════════════════════════════
// GET /admin/user/:userId — single user full profile + all resources
// ═══════════════════════════════════════════════════════════════════
router.get("/admin/user/:id", auth, admin, async (req, res) => {
  try {
    const user = await User.findById(req.params.id)
      .select("-password -devices")
      .lean();
    if (!user) return res.status(404).json({ error: "User not found" });

    const [vpsList, networks, mongoDbs, sqlDbs, nginxRoutes] =
      await Promise.all([
        Vps.find({ userId: req.params.id }).lean(),
        Network.find({ userId: req.params.id }).lean(),
        Mongo.find({ userId: req.params.id }).select("-password").lean(),
        Sql.find({ userId: req.params.id }).select("-password").lean(),
        NginxConf.find({ userId: req.params.id }).lean(),
      ]);

    res.json({
      user,
      resources: {
        vps: { count: vpsList.length, data: vpsList },
        networks: { count: networks.length, data: networks },
        mongo: { count: mongoDbs.length, data: mongoDbs },
        sql: { count: sqlDbs.length, data: sqlDbs },
        nginx: { count: nginxRoutes.length, data: nginxRoutes },
      },
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ═══════════════════════════════════════════════════════════════════
// PATCH /admin/user/:id/role — change user role
// ═══════════════════════════════════════════════════════════════════
router.patch("/admin/user/:id/role", auth, admin, async (req, res) => {
  const { role } = req.body;
  if (!["user", "admin"].includes(role))
    return res.status(400).json({ error: "role must be 'user' or 'admin'" });
  try {
    await User.findByIdAndUpdate(req.params.id, { role });
    res.json({ status: "updated", role });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ═══════════════════════════════════════════════════════════════════
// PATCH /admin/user/:id/plan — update plan / vps limit
// ═══════════════════════════════════════════════════════════════════
router.patch("/admin/user/:id/plan", auth, admin, async (req, res) => {
  const { plan, purchasedCount } = req.body;
  try {
    const update = {};
    if (plan !== undefined) update.plan = plan;
    if (purchasedCount !== undefined) update.purchasedCount = purchasedCount;
    await User.findByIdAndUpdate(req.params.id, update);
    res.json({ status: "updated", ...update });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

module.exports = router;
