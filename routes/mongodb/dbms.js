// routes/mongoCrud.js
const express = require("express");
const { MongoClient, ObjectId } = require("mongodb");
const { auth } = require("../../middleware/auth");
const MongodbModel = require("../../models/mongo"); // ← same model as mongoUser.js

const router = express.Router();

// ─── FIX: was using dbRecord.url — correct field is mongoUrl ─────────────────
async function getUserDb(userId, dbName) {
  const dbRecord = await MongodbModel.findOne({ userId, dbName });
  if (!dbRecord) throw new Error("Database not found or access denied");

  const client = new MongoClient(dbRecord.mongoUrl); // ← FIX: .mongoUrl not .url
  await client.connect();
  // Return both client and the actual db object
  const db = client.db(dbRecord.dbName);
  return { client, db };
}

// ═══════════════════════════════════════════════════════════════════
// COLLECTIONS
// ═══════════════════════════════════════════════════════════════════

// GET /:dbName/collections — list all collections
router.get("/mongo/:dbName/collections", auth, async (req, res) => {
  const { dbName } = req.params;
  const userId = req.user.id;
  try {
    const { client, db } = await getUserDb(userId, dbName);
    const cols = await db.listCollections().toArray();
    await client.close();
    res.json({
      dbName,
      count: cols.length,
      collections: cols.map((c) => ({
        name: c.name,
        type: c.type || "collection",
        options: c.options || {},
      })),
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// POST /:dbName/collections — create collection
router.post("/mongo/:dbName/collections", auth, async (req, res) => {
  const { dbName } = req.params;
  const { collectionName } = req.body;
  const userId = req.user.id;
  if (!collectionName)
    return res.status(400).json({ error: "collectionName required" });
  try {
    const { client, db } = await getUserDb(userId, dbName);
    await db.createCollection(collectionName);
    await client.close();
    res.json({ status: "created", collectionName });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// DELETE /:dbName/collections/:name — drop collection
router.delete(
  "/mongo/:dbName/collections/:collectionName",
  auth,
  async (req, res) => {
    const { dbName, collectionName } = req.params;
    const userId = req.user.id;
    try {
      const { client, db } = await getUserDb(userId, dbName);
      await db.collection(collectionName).drop();
      await client.close();
      res.json({ status: "dropped", collectionName });
    } catch (err) {
      res.status(500).json({ error: err.message });
    }
  },
);

// ═══════════════════════════════════════════════════════════════════
// DOCUMENTS
// ═══════════════════════════════════════════════════════════════════

// GET /:dbName/:collectionName?page=1&limit=20&search=
router.get("/mongo/:dbName/:collectionName", auth, async (req, res) => {
  const { dbName, collectionName } = req.params;
  const userId = req.user.id;
  const page = Math.max(1, parseInt(req.query.page) || 1);
  const limit = Math.min(100, parseInt(req.query.limit) || 20);
  const skip = (page - 1) * limit;

  try {
    const { client, db } = await getUserDb(userId, dbName);
    const col = db.collection(collectionName);
    const total = await col.countDocuments();
    const docs = await col.find({}).skip(skip).limit(limit).toArray();

    const indexes = await col.indexes();
    console.log(indexes);
    await client.close();
    res.json({
      collectionName,
      indexes,
      page,
      limit,
      total,
      pages: Math.ceil(total / limit),
      documents: docs,
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

router.delete(
  "/mongo/:dbName/:collectionName/indexes/:indexName",
  auth,
  async (req, res) => {
    const { dbName, collectionName, indexName } = req.params;
    const userId = req.user.id;

    try {
      const { client, db } = await getUserDb(userId, dbName);
      const collection = db.collection(collectionName);

      // सुरक्षा: _id index delete nahi hone dena
      if (indexName === "_id_") {
        return res
          .status(400)
          .json({ error: "Cannot delete default _id index" });
      }

      await collection.dropIndex(indexName);

      await client.close();

      res.json({
        message: "Index deleted successfully",
        dbName,
        collectionName,
        indexName,
      });
    } catch (err) {
      res.status(500).json({ error: err.message });
    }
  },
);

// POST /:dbName/:collectionName — insert document
router.post("/mongo/:dbName/:collectionName", auth, async (req, res) => {
  const { dbName, collectionName } = req.params;
  const userId = req.user.id;
  let doc = req.body;

  // Validate: must be object, not array
  if (typeof doc !== "object" || Array.isArray(doc))
    return res.status(400).json({ error: "Body must be a JSON object" });

  // Strip any _id user may have sent to avoid conflicts
  delete doc._id;

  try {
    const { client, db } = await getUserDb(userId, dbName);
    const result = await db.collection(collectionName).insertOne(doc);
    await client.close();
    res.json({ status: "inserted", insertedId: result.insertedId });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// PUT /:dbName/:collectionName/:id — update document
router.put("/mongo/:dbName/:collectionName/:id", auth, async (req, res) => {
  const { dbName, collectionName, id } = req.params;
  const userId = req.user.id;
  const updateData = req.body;

  // Remove _id from update payload
  delete updateData._id;

  let objectId;
  try {
    objectId = new ObjectId(id);
  } catch {
    return res.status(400).json({ error: "Invalid document id" });
  }

  try {
    const { client, db } = await getUserDb(userId, dbName);
    const result = await db
      .collection(collectionName)
      .updateOne({ _id: objectId }, { $set: updateData });
    await client.close();
    if (result.matchedCount === 0)
      return res.status(404).json({ error: "Document not found" });
    res.json({
      status: "updated",
      matchedCount: result.matchedCount,
      modifiedCount: result.modifiedCount,
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// DELETE /:dbName/:collectionName/:id — delete document
router.delete("/mongo/:dbName/:collectionName/:id", auth, async (req, res) => {
  const { dbName, collectionName, id } = req.params;
  const userId = req.user.id;

  let objectId;
  try {
    objectId = new ObjectId(id);
  } catch {
    return res.status(400).json({ error: "Invalid document id" });
  }

  try {
    const { client, db } = await getUserDb(userId, dbName);
    const result = await db
      .collection(collectionName)
      .deleteOne({ _id: objectId });
    await client.close();
    if (result.deletedCount === 0)
      return res.status(404).json({ error: "Document not found" });
    res.json({ status: "deleted", deletedCount: result.deletedCount });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// GET /:dbName/:collectionName/stats — collection stats
router.get("/mongo/:dbName/:collectionName/stats", auth, async (req, res) => {
  const { dbName, collectionName } = req.params;
  const userId = req.user.id;
  try {
    const { client, db } = await getUserDb(userId, dbName);
    const stats = await db.command({ collStats: collectionName });
    await client.close();
    res.json({
      collectionName,
      count: stats.count,
      storageSize: stats.storageSize,
      avgObjSize: stats.avgObjSize || 0,
      nindexes: stats.nindexes,
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

module.exports = router;
