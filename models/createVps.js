const mongoose = require("mongoose");

const VpsSchema = new mongoose.Schema(
  {
    userId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "User",
      required: true,
      index: true,
    },

    os: {
      type: String,
      enum: ["ubuntu", "debian", "alpine"],
      default: "ubuntu",
    },

    container: {
      type: String,
      required: true,
      unique: true,
      index: true,
    },

    network: {
      type: String,
      required: true,
      index: true,
    },

    sshPort: {
      type: Number,
      required: true,
      unique: true,
      index: true,
    },

    httpPort: {
      type: Number,
      required: true,
      unique: true,
      index: true,
    },

    ram: {
      type: String, // MB
      default: 512,
    },

    cpu: {
      type: String,
      default: 0.2,
    },

    volume: {
      type: String,
      required: true,
    },

    domain: {
      type: String,
      default: "",
      lowercase: true,
      trim: true,
    },
    ssh: {
      type: String,
      default: "ssh root@SERVER-IP -p port",
    },
    status: {
      type: String,
      enum: ["creating", "running", "stopped", "error"],
      default: "creating",
      index: true,
    },
  },
  {
    timestamps: true,
  },
);

module.exports = mongoose.model("Vps", VpsSchema);
