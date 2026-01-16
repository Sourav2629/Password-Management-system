const User = require("../models/User");
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");
const { isStrongPassword } = require("../utils/passwordUtils");

exports.register = async (req, res) => {
  try {
    const { username, email, password } = req.body;

    if (!isStrongPassword(password)) {
      return res.status(400).json({ message: "Weak password" });
    }

    const existingUser = await User.findOne({ email });
    if (existingUser) {
      return res.status(409).json({ message: "Email already registered" });
    }

    const hash = await bcrypt.hash(password, 10);
    const createdAt = new Date();
    const expiresAt = new Date();
    expiresAt.setDate(
      createdAt.getDate() + parseInt(process.env.PASSWORD_EXPIRY_DAYS)
    );

    await User.create({
      username,
      email,
      passwordHash: hash,
      passwordCreatedAt: createdAt,
      passwordExpiresAt: expiresAt,
      passwordHistory: [{ hash, changedAt: createdAt }]
    });

    res.json({ message: "User registered successfully" });
  } catch (err) {
    res.status(500).json({ message: "Server error" });
  }
};


exports.login = async (req, res) => {
  const { email, password } = req.body;
  const user = await User.findOne({ email });

  if (!user) return res.status(404).json({ message: "User not found" });
  if (new Date() > user.passwordExpiresAt)
    return res.status(403).json({ message: "Password expired" });

  const match = await bcrypt.compare(password, user.passwordHash);
  if (!match) return res.status(401).json({ message: "Invalid credentials" });

  const token = jwt.sign({ id: user._id }, process.env.JWT_SECRET, {
    expiresIn: "1h"
  });

  res.json({ token });
};

exports.changePassword = async (req, res) => {
  const { newPassword } = req.body;
  const user = await User.findById(req.user.id);

  if (!isStrongPassword(newPassword)) {
    return res.status(400).json({ message: "Weak password" });
  }

  for (let old of user.passwordHistory) {
    if (await bcrypt.compare(newPassword, old.hash)) {
      return res.status(400).json({ message: "Password reuse not allowed" });
    }
  }

  const hash = await bcrypt.hash(newPassword, 10);
  const now = new Date();
  const expires = new Date();
  expires.setDate(now.getDate() + 30);

  user.passwordHash = hash;
  user.passwordCreatedAt = now;
  user.passwordExpiresAt = expires;
  user.passwordHistory.push({ hash, changedAt: now });

  await user.save();
  res.json({ message: "Password updated" });
};

exports.resetExpiredPassword = async (req, res) => {
  const { email, oldPassword, newPassword } = req.body;

  const user = await User.findOne({ email });
  if (!user) {
    return res.status(404).json({ message: "User not found" });
  }

  // Verify old password
  const match = await bcrypt.compare(oldPassword, user.passwordHash);
  if (!match) {
    return res.status(401).json({ message: "Old password incorrect" });
  }

  // Check password strength
  if (!isStrongPassword(newPassword)) {
    return res.status(400).json({ message: "Weak password" });
  }

  // Prevent reuse
  for (let old of user.passwordHistory) {
    if (await bcrypt.compare(newPassword, old.hash)) {
      return res.status(400).json({ message: "Password reuse not allowed" });
    }
  }

  // Update password
  const hash = await bcrypt.hash(newPassword, 10);
  const now = new Date();
  const expires = new Date();
  expires.setDate(
    now.getDate() + parseInt(process.env.PASSWORD_EXPIRY_DAYS)
  );

  user.passwordHash = hash;
  user.passwordCreatedAt = now;
  user.passwordExpiresAt = expires;
  user.passwordHistory.push({ hash, changedAt: now });

  await user.save();

  res.json({ message: "Password reset successfully. Please login again." });
};

