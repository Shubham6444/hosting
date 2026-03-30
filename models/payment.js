const mongoose = require("mongoose");

const UserSchema = new mongoose.Schema(
  {
    email: {
      type: String,
      required: true,
      unique: true,
      lowercase: true,
    },

    purchasedCount: {
      type: Number,
      default: 0,
    },

    plan: {
      type: String,
      enum: ["free", "paid"],
      default: "free",
    },
  },
  {
    timestamps: true,
  },
);

module.exports = mongoose.model("User", UserSchema);
