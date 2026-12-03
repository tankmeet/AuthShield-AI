
const express = require("express");

const {
    getLoginEvents,
    getAIHealth
} = require("../controllers/securityController");

const router = express.Router();

// Security activity and risk statistics
router.get("/events", getLoginEvents);

// Live AI engine health monitoring
router.get("/health", getAIHealth);

module.exports = router;
