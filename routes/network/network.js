const express = require("express");
const router = express.Router();
const { auth } = require("../../middleware/auth"); // your auth middleware
const {
  createNetwork,
  listNetworks,
  deleteNetwork,
} = require("../network/helper");
// Create Network

// Create a new network
router.post("/create_network", auth, async (req, res) => {
  try {
    let { network } = req.body;
    const userId = req.user.id;

    // 1️⃣ Validate input
    if (!network || !network.trim()) {
      return res.status(400).json({ error: "Network name required" });
    }

    network = network.trim();

    // 2️⃣ Generate actual network name (with prefix)
    const networkName = `net_${network}`;

    // 3️⃣ Fetch all networks for this user
    const nets = await listNetworks(userId);
    console.log(
      "Existing networks for user:",
      nets.map((n) => n.network),
    );

    // 4️⃣ Check if this network already exists
    const exists = nets.some((x) => x.network === networkName);
    if (exists) {
      return res.status(400).json({ message: "Network already exists" });
    }

    // 5️⃣ Create network (Docker + DB)
    let net;
    try {
      net = await createNetwork(userId, networkName);
    } catch (err) {
      console.error("Docker network creation failed:", err.message);
      return res.status(500).json({ error: "Docker network creation failed" });
    }

    // 6️⃣ Respond success
    res.json({
      message: "Network created",
      id: net.id,
      network: networkName,
    });
  } catch (err) {
    console.error("Error in /create_network:", err);
    res.status(500).json({ error: "Internal server error" });
  }
});

// Show Networks
router.get("/show_network", auth, async (req, res) => {
  try {
    const userId = req.user.id;
    const nets = await listNetworks(userId);
    res.json(nets);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Delete Network
router.delete("/delete_network", auth, async (req, res) => {
  try {
    const { network } = req.body;
    const userId = req.user.id;

    if (!network)
      return res.status(400).json({ error: "Network name required" });

    await deleteNetwork(userId, `net_${network}`);
    res.json({ message: "Network deleted" });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

module.exports = router;
