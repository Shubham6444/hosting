const Docker = require("dockerode");
const docker = new Docker({ socketPath: "/var/run/docker.sock" });
const NetworkModel = require("../../models/network");
const Vps = require("../../models/createVps");

// Create Network
async function createNetwork(userId, networkName) {
  // Check if network already exists in DB
  const exists = await NetworkModel.findOne({ network: networkName });
  if (exists) throw new Error("Network already exists");

  // Create Docker network
  const network = await docker.createNetwork({ Name: networkName });

  // Save to DB
  const netDoc = new NetworkModel({ userId, network: networkName });
  await netDoc.save();

  return network;
}

async function listNetworks(userId) {
  try {
    // 1️⃣ All custom networks
    const customNets = await NetworkModel.find({ userId }).select("network");

    // 2️⃣ All VPS networks (unique)
    const vpsList = await Vps.find({ userId }).select("network");

    const vpsNetworks = [...new Set(vpsList.map((v) => v.network))];

    // 3️⃣ Merge all networks
    const allNetworks = [...vpsNetworks, ...customNets.map((n) => n.network)];

    // remove duplicates
    const uniqueNetworks = [...new Set(allNetworks)];

    // 4️⃣ Count containers per network
    const result = await Promise.all(
      uniqueNetworks.map(async (net) => {
        const count = await Vps.countDocuments({
          userId,
          network: net,
        });

        return {
          network: net,
          containers: count,
        };
      }),
    );

    return result;
  } catch (err) {
    console.error("Error fetching networks:", err);
    return [];
  }
}
// Delete Network
async function deleteNetwork(userId, networkName) {
  const netDoc = await NetworkModel.findOne({ userId, network: networkName });
  if (!netDoc) throw new Error("Network not found");

  // Remove from Docker
  const network = docker.getNetwork(networkName);
  await network.remove();

  // Remove from DB
  await netDoc.deleteOne();
  return true;
}

module.exports = { createNetwork, listNetworks, deleteNetwork };
