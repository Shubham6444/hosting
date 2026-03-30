const express = require("express");
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");

const User = require("../../models/User");
const { sendOTP } = require("../../utils/otp");
const { setOTP, getOTP, deleteOTP } = require("../../utils/otpTempStore");

const { auth, admin } = require("../../middleware/auth");
const router = express.Router();

/* REGISTER */

// 1️⃣ Register route: OTP send only, no DB save yet
router.post("/register", async (req, res) => {
  const { fullName, email, mobile, password } = req.body;

  if (!fullName || !email || !mobile || !password) {
    return res.json({ message: "All fields required" });
  }

  const exist = await User.findOne({ email });
  if (exist) return res.json({ message: "Email already exists" });

  const hash = await bcrypt.hash(password, 10);

  const otp = await sendOTP(email); // send OTP
  console.log("OTP sent to console for dev:", otp);

  // Save OTP and user data temporarily in memory
  setOTP(email, { fullName, email, mobile, password: hash }, otp);

  res.json({ message: "OTP sent. Verify to complete registration." });
});

// 2️⃣ Verify OTP route
router.post("/verify-otp", async (req, res) => {
  const { email, otp } = req.body;

  const record = getOTP(email);
  if (!record) return res.json({ message: "OTP expired or not found" });

  if (record.otp !== otp) return res.json({ message: "Invalid OTP" });

  // OTP correct → create user in DB
  const user = new User(record.userData);
  await user.save();

  // Remove OTP from memory
  deleteOTP(email);

  res.json({ message: "User registered successfully" });
});

/* LOGIN */

router.post("/login", async (req, res) => {
  const { email, password } = req.body;

  const user = await User.findOne({ email });

  if (!user) {
    return res.json({ message: "User not found" });
  }

  const match = await bcrypt.compare(password, user.password);

  if (!match) {
    return res.json({ message: "Invalid password" });
  }

  const token = jwt.sign(
    {
      id: user._id,
      role: user.role,
    },
    process.env.JWT_SECRET,
    { expiresIn: "7d" },
  );
  console.log(user.role);
  res.json({
    message: "Login success",
    token,
  });
});

router.get("/profile", auth, async (req, res) => {
  try {
    const user = await User.findById(req.user.id).select("-password -otp");

    if (!user) {
      return res.status(404).json({ message: "User not found" });
    }

    res.json({
      message: "Profile fetched",
      user,
    });
  } catch (err) {
    res.status(500).json({ message: "Server error" });
  }
});
module.exports = router;
