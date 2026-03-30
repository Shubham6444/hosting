const mongoose = require("mongoose");

const MysqlSchema = new mongoose.Schema(
  {
    userId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "User", // 👈 link with user collection
      required: true,
      index: true,
    },
    username: {
      type: String,
      required: true,
      unique: true, // duplicate mysql username na bane
    },
    password: {
      type: String,
      required: true,
    },
    dbName: {
      type: String,
      required: true,
      unique: true, // ek db ek hi baar bane
    },
    mysqlUrl: {
      type: String,
      required: true,
    },
  },
  { timestamps: true },
);

module.exports = mongoose.model("Mysql", MysqlSchema);
