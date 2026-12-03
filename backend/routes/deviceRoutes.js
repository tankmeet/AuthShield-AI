
const express = require("express");

const {
    getDevices,
    revokeDevice
} = require("../controllers/deviceController");

const router = express.Router();

// Require an authenticated session
function requireAuth(req, res, next) {
    if (!req.session?.userId) {
        return res.status(401).json({
            message: "Authentication required"
        });
    }

    next();
}

// Protect state-changing requests
function verifyOrigin(req, res, next) {
    const allowedOrigin =
        process.env.FRONTEND_URL ||
        "http://localhost:3000";

    if (req.get("origin") !== allowedOrigin) {
        return res.status(403).json({
            message: "Invalid request origin"
        });
    }

    next();
}

router.get("/", requireAuth, getDevices);

router.delete(
    "/:deviceId",
    requireAuth,
    verifyOrigin,
    revokeDevice
);

module.exports = router;
