// function generateOTP() {
//   return Math.floor(100000 + Math.random() * 900000);
// }

// module.exports = generateOTP;

const nodemailer = require("nodemailer");

// Configure your Gmail SMTP here
const transporter = nodemailer.createTransport({
  service: "gmail",
  auth: {
    user: "nginxsoft@gmail.com", // Your Gmail
    pass: "iemtkgqtrojoqwjg", // Your App Password
  },
});

/**
 * Generate a numeric OTP of given length
 * @param {number} length
 * @returns {string} OTP
 */
function generateOTP(length = 6) {
  return Math.floor(Math.random() * 10 ** length)
    .toString()
    .padStart(length, "0");
}

/**
 * Send OTP via Gmail
 * @param {string} to - Recipient email
 * @param {number} length - OTP length (default 6)
 * @returns {Promise<string>} OTP
 */
async function sendOTP(to, length = 6) {
  const otp = generateOTP(length);

  const mailOptions = {
    from: "nginxsoft@gmail.com", // Must match SMTP user
    to: to,
    subject: "Your OTP Code",
    text: `Your OTP is: ${otp}`,
  };

  return new Promise((resolve, reject) => {
    transporter.sendMail(mailOptions, (error, info) => {
      if (error) {
        reject(error);
      } else {
        resolve(otp); // Return OTP so caller can verify
      }
    });
  });
}

module.exports = { sendOTP, generateOTP };
