const mongoose = require("mongoose");

const passwordHistorySchema = new mongoose.Schema({
  hash: String,
  changedAt: Date
});

const userSchema = new mongoose.Schema({
  username: String,
  email: { type: String, unique: true },
  passwordHash: String,
  role: { type: String, default: "user" },
  passwordHistory: [passwordHistorySchema],
  passwordCreatedAt: Date,
  passwordExpiresAt: Date
});

module.exports = mongoose.model("User", userSchema);
