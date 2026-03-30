// const express = require("express");
// // const cors = require("cors");
// const crypto = require("crypto");
// const {
//   generateRegistrationOptions,
//   verifyRegistrationResponse,
//   generateAuthenticationOptions,
//   verifyAuthenticationResponse,
// } = require("@simplewebauthn/server");

// const { isoBase64URL } = require("@simplewebauthn/server/helpers");

// const router = express.Router();
// // app.use(cors({ origin: "http://localhost:5173", credentials: true }));
// // app.use(express.json());

// const users = {};
// const rpName = "My App";
// const rpID = "localhost";
// const origin = "http://localhost:5173";

// function toBase64URL(value) {
//   if (!value) throw new Error("toBase64URL: value is null/undefined");
//   if (typeof value === "string") return value;
//   if (value instanceof Uint8Array) return isoBase64URL.fromBuffer(value);
//   if (Buffer.isBuffer(value)) return value.toString("base64url");
//   if (typeof value === "object")
//     return Buffer.from(Object.values(value)).toString("base64url");
//   throw new Error("Cannot convert to base64url: " + typeof value);
// }

// // ================= REGISTER OPTIONS =================
// router.post("/register/options", async (req, res) => {
//   try {
//     const { username } = req.body;
//     const userID = crypto.randomBytes(32);
//     users[username] = { id: userID, username, devices: [] };

//     const options = await generateRegistrationOptions({
//       rpName,
//       rpID,
//       userID,
//       userName: username,
//       authenticatorSelection: {
//         userVerification: "preferred", // ✅ don't require biometrics
//       },
//     });

//     users[username].currentChallenge = options.challenge;
//     console.log(users);
//     res.json({
//       ...options,
//       user: { ...options.user, id: toBase64URL(options.user.id) },
//     });
//   } catch (err) {
//     console.error("REGISTER OPTIONS ERROR:", err);
//     res.status(500).json({ error: err.message });
//   }
// });

// // ================= VERIFY REGISTER =================
// router.post("/register/verify", async (req, res) => {
//   try {
//     const { username, attestation } = req.body;
//     const user = users[username];
//     if (!user) return res.status(404).json({ error: "User not found" });

//     const verification = await verifyRegistrationResponse({
//       response: attestation,
//       expectedChallenge: user.currentChallenge,
//       expectedOrigin: origin,
//       expectedRPID: rpID,
//       requireUserVerification: false, // ✅
//     });

//     if (verification.verified && verification.registrationInfo) {
//       const { credential } = verification.registrationInfo;

//       if (!credential?.id) {
//         console.error("No credential.id found in registrationInfo");
//         return res.status(500).json({ error: "credential.id missing" });
//       }

//       user.devices.push({
//         credentialID: credential.id,
//         credentialPublicKey: credential.publicKey,
//         counter: credential.counter,
//       });

//       console.log("Stored credentialID:", credential.id);
//     }

//     res.json({ verified: verification.verified });
//   } catch (err) {
//     console.error("VERIFY REGISTER ERROR:", err);
//     res.status(400).json({ error: err.message });
//   }
// });

// // ================= LOGIN OPTIONS =================
// router.post("/login/options", async (req, res) => {
//   try {
//     const { username } = req.body;
//     const user = users[username];
//     if (!user) return res.status(400).json({ error: "User not found" });
//     if (!user.devices?.length)
//       return res.status(400).json({ error: "No passkey found" });

//     const allowCredentials = user.devices
//       .filter(
//         (dev) =>
//           typeof dev.credentialID === "string" && dev.credentialID.length > 0,
//       )
//       .map((dev) => ({
//         id: dev.credentialID,
//         type: "public-key",
//       }));

//     if (!allowCredentials.length)
//       return res.status(400).json({ error: "No valid credentials" });

//     const options = await generateAuthenticationOptions({
//       rpID,
//       allowCredentials,
//       userVerification: "preferred", // ✅
//     });

//     user.currentChallenge = options.challenge;
//     console.log(users.aa.devices);
//     res.json(options);
//   } catch (err) {
//     console.error("LOGIN OPTIONS ERROR:", err);
//     res.status(500).json({ error: err.message });
//   }
// });

// // ================= VERIFY LOGIN =================
// router.post("/login/verify", async (req, res) => {
//   try {
//     const { username, assertion } = req.body;
//     const user = users[username];
//     if (!user) return res.status(404).json({ error: "User not found" });

//     const device = user.devices.find((d) => d.credentialID === assertion.rawId);
//     if (!device) {
//       console.error("rawId from browser:", assertion.rawId);
//       console.error(
//         "stored IDs:",
//         user.devices.map((d) => d.credentialID),
//       );
//       return res.status(400).json({ error: "Device not found" });
//     }

//     const verification = await verifyAuthenticationResponse({
//       response: assertion,
//       expectedChallenge: user.currentChallenge,
//       expectedOrigin: origin,
//       expectedRPID: rpID,
//       requireUserVerification: false, // ✅
//       credential: {
//         id: device.credentialID,
//         publicKey: device.credentialPublicKey,
//         counter: device.counter,
//       },
//     });

//     if (verification.verified) {
//       device.counter = verification.authenticationInfo.newCounter;
//     }

//     res.json({ verified: verification.verified });
//   } catch (err) {
//     console.error("LOGIN VERIFY ERROR:", err);
//     res.status(400).json({ error: err.message });
//   }
// });

// module.exports = router;

const express = require("express");
const crypto = require("crypto");
const {
  generateRegistrationOptions,
  verifyRegistrationResponse,
  generateAuthenticationOptions,
  verifyAuthenticationResponse,
} = require("@simplewebauthn/server");
const { isoBase64URL } = require("@simplewebauthn/server/helpers");
const User = require("../../models/User");
const { auth } = require("../../middleware/auth"); // your existing JWT middleware

const router = express.Router();

const rpName = "My App";
const rpID = "nginxsoft";
const origin = "https://nginxsoft.online";

// ================= STATUS — does this user have a passkey? =================
router.get("/passkey/status", auth, async (req, res) => {
  try {
    const user = await User.findById(req.user.id).select("devices");
    if (!user) return res.status(404).json({ error: "User not found" });
    res.json({ hasPasskey: user.devices && user.devices.length > 0 });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ================= REGISTER OPTIONS =================
router.post("/passkey/register/options", auth, async (req, res) => {
  try {
    const user = await User.findById(req.user.id);
    if (!user) return res.status(404).json({ error: "User not found" });

    // Use stored webauthnUserID or create one
    let webauthnUserID = user.webauthnUserID;
    if (!webauthnUserID) {
      webauthnUserID = crypto.randomBytes(32).toString("base64url");
      user.webauthnUserID = webauthnUserID;
    }

    const userIDBuffer = Buffer.from(webauthnUserID, "base64url");

    // Exclude already registered credentials so device can't re-register same key
    const excludeCredentials = (user.devices || []).map((dev) => ({
      id: dev.credentialID,
      type: "public-key",
    }));

    const options = await generateRegistrationOptions({
      rpName,
      rpID,
      userID: userIDBuffer,
      userName: user.email,
      userDisplayName: user.fullName,
      excludeCredentials,
      authenticatorSelection: { userVerification: "preferred" },
    });

    user.currentChallenge = options.challenge;
    await user.save();

    res.json({
      ...options,
      user: {
        ...options.user,
        id:
          typeof options.user.id === "string"
            ? options.user.id
            : Buffer.from(options.user.id).toString("base64url"),
      },
    });
  } catch (err) {
    console.error("REGISTER OPTIONS ERROR:", err);
    res.status(500).json({ error: err.message });
  }
});

// ================= VERIFY REGISTER =================
router.post("/passkey/register/verify", auth, async (req, res) => {
  try {
    const { attestation } = req.body;
    const user = await User.findById(req.user.id);
    if (!user) return res.status(404).json({ error: "User not found" });

    const verification = await verifyRegistrationResponse({
      response: attestation,
      expectedChallenge: user.currentChallenge,
      expectedOrigin: origin,
      expectedRPID: rpID,
      requireUserVerification: false,
    });

    if (verification.verified && verification.registrationInfo) {
      const { credential } = verification.registrationInfo;
      if (!credential?.id) {
        return res.status(500).json({ error: "credential.id missing" });
      }

      // One device per user — remove old devices first (optional strict mode)
      // user.devices = [];  // uncomment to enforce single device

      // Check if this credential already exists (prevent duplicates)
      const alreadyExists = user.devices.some(
        (d) => d.credentialID === credential.id,
      );

      if (!alreadyExists) {
        user.devices.push({
          credentialID: credential.id,
          credentialPublicKey: Buffer.from(credential.publicKey),
          counter: credential.counter,
        });
      }

      user.currentChallenge = undefined;
      await user.save();
    }

    res.json({ verified: verification.verified });
  } catch (err) {
    console.error("VERIFY REGISTER ERROR:", err);
    res.status(400).json({ error: err.message });
  }
});

// ================= LOGIN OPTIONS (no auth middleware — user not logged in yet) =================
router.post("/passkey/login/options", async (req, res) => {
  try {
    const { email } = req.body;
    if (!email) return res.status(400).json({ error: "Email required" });

    const user = await User.findOne({ email: email.toLowerCase() });
    if (!user) return res.status(400).json({ error: "User not found" });
    if (!user.devices?.length)
      return res.status(400).json({ error: "No passkey registered" });

    const allowCredentials = user.devices
      .filter(
        (dev) =>
          typeof dev.credentialID === "string" && dev.credentialID.length > 0,
      )
      .map((dev) => ({ id: dev.credentialID, type: "public-key" }));

    if (!allowCredentials.length)
      return res.status(400).json({ error: "No valid credentials" });

    const options = await generateAuthenticationOptions({
      rpID,
      allowCredentials,
      userVerification: "preferred",
    });

    user.currentChallenge = options.challenge;
    await user.save();

    res.json(options);
  } catch (err) {
    console.error("LOGIN OPTIONS ERROR:", err);
    res.status(500).json({ error: err.message });
  }
});

// ================= VERIFY LOGIN =================
router.post("/passkey/login/verify", async (req, res) => {
  try {
    const { email, assertion } = req.body;
    if (!email) return res.status(400).json({ error: "Email required" });

    const user = await User.findOne({ email: email.toLowerCase() });
    if (!user) return res.status(404).json({ error: "User not found" });

    const device = user.devices.find((d) => d.credentialID === assertion.rawId);
    if (!device) return res.status(400).json({ error: "Device not found" });

    const verification = await verifyAuthenticationResponse({
      response: assertion,
      expectedChallenge: user.currentChallenge,
      expectedOrigin: origin,
      expectedRPID: rpID,
      requireUserVerification: false,
      credential: {
        id: device.credentialID,
        publicKey: new Uint8Array(device.credentialPublicKey),
        counter: device.counter,
      },
    });

    if (verification.verified) {
      device.counter = verification.authenticationInfo.newCounter;
      user.currentChallenge = undefined;
      await user.save();

      // Issue JWT using your existing method
      const jwt = require("jsonwebtoken");
      const token = jwt.sign(
        { id: user._id, email: user.email, role: user.role },
        process.env.JWT_SECRET,
        { expiresIn: "7d" },
      );

      return res.json({
        verified: true,
        token,
        user: {
          id: user._id,
          email: user.email,
          fullName: user.fullName,
          role: user.role,
        },
      });
    }

    res.json({ verified: false });
  } catch (err) {
    console.error("LOGIN VERIFY ERROR:", err);
    res.status(400).json({ error: err.message });
  }
});

// ================= REMOVE PASSKEY =================
router.delete("/passkey/remove", auth, async (req, res) => {
  try {
    const user = await User.findById(req.user.id);
    if (!user) return res.status(404).json({ error: "User not found" });
    user.devices = [];
    user.currentChallenge = undefined;
    await user.save();
    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

module.exports = router;
