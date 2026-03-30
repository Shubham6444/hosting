require("dotenv").config();
const express = require("express");
const router = express.Router();

const { auth } = require("../../middleware/auth");
const MysqlModel = require("../../models/mysql");
const { createMysqlUser, deleteMysqlUser } = require("./mysqlHelper");

// ✅ CREATE
router.post("/create_mysql_user", auth, async (req, res) => {
  const { username, password } = req.body;
  const userId = req.user.id;

  if (!username || !password) {
    return res.status(400).json({ error: "username & password required" });
  }

  try {
    const count = await MysqlModel.countDocuments({ userId });
    if (count >= 3) {
      return res.status(403).json({
        error: "Max 3 MySQL DB allowed",
      });
    }

    const exist = await MysqlModel.findOne({ username });
    if (exist) {
      return res.status(409).json({ error: "Username already exists" });
    }

    const data = await createMysqlUser(username, password);

    const record = new MysqlModel({
      userId,
      username,
      password,
      dbName: data.dbName,
      mysqlUrl: data.url,
    });

    await record.save();

    res.json({
      status: "success",
      dbName: data.dbName,
      username,
      password, // 👈 frontend ko dikhane ke liye
      host: "server.nginxsoft.online", // ya server IP
      port: 3306,
    });
  } catch (err) {
    console.error("Create Error:", err);
    res.status(500).json({ error: err.message });
  }
});

// ✅ DELETE
router.delete("/delete_mysql_user/:username", auth, async (req, res) => {
  const { username } = req.params;
  const userId = req.user.id;

  try {
    const record = await MysqlModel.findOne({ username, userId });

    if (!record) {
      return res.status(404).json({ error: "User not found" });
    }

    await deleteMysqlUser(record.username, record.dbName);
    await MysqlModel.deleteOne({ _id: record._id });

    res.json({
      status: "success",
      message: `Deleted ${username}`,
    });
  } catch (err) {
    console.error("Delete Error:", err);
    res.status(500).json({ error: err.message });
  }
});

// ✅ LIST
router.get("/my_mysql_dbs", auth, async (req, res) => {
  try {
    const userId = req.user.id;

    const dbs = await MysqlModel.find({ userId });

    res.json({
      count: dbs.length,
      databases: dbs.map((db) => ({
        username: db.username,
        password: db.password,
        dbName: db.dbName,
        host: "server.nginxsoft.online", // 👈 important
        port: 3306,
        createdAt: db.createdAt,
      })),
    });
  } catch (err) {
    console.error("Fetch Error:", err);
    res.status(500).json({ error: err.message });
  }
});

module.exports = router;
