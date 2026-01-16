const express = require("express");
const router = express.Router();
const auth = require("../middleware/authMiddleware");

const {
  register,
  login,
  changePassword,
  resetExpiredPassword
} = require("../controllers/authController");

router.post("/register", register);
router.post("/login", login);

// Normal password change (requires login)
router.post("/change-password", auth, changePassword);

// expired password reset (no token)
router.post("/reset-expired-password", resetExpiredPassword);


module.exports = router;
