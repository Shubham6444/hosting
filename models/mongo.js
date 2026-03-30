const mongoose = require("mongoose");

const MongodbSchema = new mongoose.Schema(
  {
    userId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "User",
      required: true,
      index: true,
    },
    username: {
      type: String,
      required: true,
      unique: true, // same username duplicate na ho
    },
    password: {
      type: String,
      required: true,
    },
    dbName: {
      type: String,
      required: true,
    },
    mongoUrl: {
      type: String,
      required: true,
    },
  },
  { timestamps: true },
);

module.exports = mongoose.model("Mongodb", MongodbSchema);
