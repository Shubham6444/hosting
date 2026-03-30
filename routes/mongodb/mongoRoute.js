require("dotenv").config();
const express = require("express");
const { MongoClient } = require("mongodb");

const router = express.Router();
const { createUserDb } = require("./mongoHelper");
const { auth } = require("../../middleware/auth");
const MongodbModel = require("../../models/mongo"); // updated schema

router.post("/create_mongo_user", auth, async (req, res) => {
  const { username, password } = req.body;
  const userId = req.user.id;

  if (!username || !password) {
    return res.status(400).json({ error: "username & password required" });
  }

  try {
    // 🔥 1️⃣ Check total Mongo users created by this user
    const userMongoCount = await MongodbModel.countDocuments({ userId });

    if (userMongoCount >= 3) {
      return res.status(403).json({
        error: "Limit reached! You can only create up to 3 MongoDB users",
      });
    }

    // 2️⃣ Check duplicate username
    const exist = await MongodbModel.findOne({ username });
    if (exist) {
      return res
        .status(409)
        .json({ error: `MongoDB user "${username}" already exists` });
    }

    // 3️⃣ Create MongoDB user on server
    const data = await createUserDb(username, password);

    // 4️⃣ Ping test
    const testClient = new MongoClient(data.url);
    await testClient.connect();
    await testClient.db().command({ ping: 1 });
    await testClient.close();

    // 5️⃣ Save locally
    const mongoRecord = new MongodbModel({
      userId,
      username,
      password,
      dbName: data.dbName,
      mongoUrl: data.url,
    });

    await mongoRecord.save();

    res.json({
      status: "success",
      mongoUrl: data.url,
      dbName: data.dbName,
      username,
    });
  } catch (err) {
    if (
      (err.codeName && err.codeName === "Location51003") ||
      (err.code && err.code === 51003) ||
      (err.message && err.message.includes("already exists"))
    ) {
      return res.status(409).json({ error: "MongoDB user already exists" });
    }

    console.error("MongoDB Error:", err.message || err);
    res.status(500).json({ error: "Failed to create MongoDB user" });
  }
});

router.delete("/delete_mongo_user/:username", auth, async (req, res) => {
  const { username } = req.params;

  if (!username) return res.status(400).json({ error: "Username required" });

  try {
    // 1️⃣ Find user record in local MongoDB
    const userRecord = await MongodbModel.findOne({
      username,
      userId: req.user.id,
    });
    if (!userRecord) {
      return res.status(404).json({ error: "User not found" });
    }

    const { dbName } = userRecord;

    // 2️⃣ Connect to MongoDB server as root/admin
    const rootUri =
      process.env.MONGO_ROOT_URI ||
      "mongodb://admin:SuperSecret123@localhost:27017";
    const client = new MongoClient(rootUri);

    await client.connect();

    try {
      // 3️⃣ Drop the user's database
      await client.db(dbName).dropDatabase();

      // 4️⃣ Drop the user from MongoDB server
      await client.db(dbName).command({ dropUser: username });
    } catch (err) {
      console.log("Warning: user or db might not exist on server", err.message);
    } finally {
      await client.close();
    }

    // 5️⃣ Delete record from local MongoDB
    await MongodbModel.deleteOne({ _id: userRecord._id });

    res.json({
      status: "success",
      message: `MongoDB user "${username}" deleted`,
    });
  } catch (err) {
    console.error("MongoDB Delete Error:", err.message || err);
    res.status(500).json({ error: "Failed to delete MongoDB user" });
  }
});

router.get("/my_mongo_dbs", auth, async (req, res) => {
  try {
    const userId = req.user.id;

    const dbs = await MongodbModel.find({ userId }).select(
      "username dbName mongoUrl createdAt -_id",
    ); // include url

    if (!dbs || dbs.length === 0) {
      return res.json({ count: 0, databases: [] });
    }
    res.json({
      count: dbs.length,
      databases: dbs.map((db) => ({
        username: db.username,
        dbName: db.dbName,
        url: db.mongoUrl, // MongoDB connection URL
        createdAt: db.createdAt,
      })),
    });
  } catch (err) {
    console.error("Error fetching MongoDB user DBs:", err.message || err);
    res.status(500).json({ error: "Failed to fetch MongoDB databases" });
  }
});

module.exports = router;
