// routes/analyze.js
const express = require("express");
const rateLimit = require("express-rate-limit");
const { analyzeThreat } = require("../controllers/threatController");

const router = express.Router();

// Rate limiting
const limiter = rateLimit({
  windowMs: 60 * 1000, // 1 minute
  max: 10,
  message: { error: "Too many requests, please try again later." },
});

router.post("/", limiter, analyzeThreat);

module.exports = router;
