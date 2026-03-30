const mongoose = require("mongoose");

const PasskeySchema = new mongoose.Schema({
  credentialID: {
    type: String, // base64url string
    required: true,
  },
  credentialPublicKey: {
    type: Buffer, // store raw buffer
    required: true,
  },
  counter: {
    type: Number,
    required: true,
  },
});

const UserSchema = new mongoose.Schema({
  fullName: {
    type: String,
    required: true,
  },

  email: {
    type: String,
    required: true,
    unique: true,
    lowercase: true,
  },

  mobile: {
    type: String,
    required: true,
  },

  password: {
    type: String,
    required: false, // ❗ optional if using passkeys
  },

  // ✅ PASSKEY USER ID (important)
  webauthnUserID: {
    type: String, // base64url
    unique: true,
    sparse: true,
  },

  // ✅ MULTIPLE DEVICES SUPPORT
  devices: [PasskeySchema],

  // ✅ TEMP CHALLENGE (for login/register)
  currentChallenge: {
    type: String,
  },

  purchasedCount: {
    type: Number,
    default: 1,
  },

  plan: {
    type: String,
    enum: ["free", "paid"],
    default: "free",
  },

  role: {
    type: String,
    enum: ["user", "admin"],
    default: "user",
  },

  emailVerified: {
    type: Boolean,
    default: false,
  },

  otp: String,
});

module.exports = mongoose.model("User", UserSchema);
