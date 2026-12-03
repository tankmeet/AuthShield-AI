
if (process.env.NODE_ENV !== "test") {
    require("dotenv").config();
}

const { initializeSecrets } = require("./config/secrets");

initializeSecrets();

const express = require("express");
const cookieParser = require("cookie-parser");
const cors = require("cors");
const helmet = require("helmet");
const mongoose = require("mongoose");

const requestLogger = require("./middleware/requestLogger");
const deviceRoutes = require("./routes/deviceRoutes");
const mfaRoutes = require("./routes/mfaRoutes");
const securityRoutes = require("./routes/securityRoutes");
const authRoutes = require("./routes/authRoutes");

const sessionMiddleware = require("./config/session");
const { redisClient } = require("./config/redis");

const app = express();

app.use(requestLogger);

// Trust only the designated Nginx reverse proxy
const TRUSTED_PROXY_IP =
    process.env.TRUSTED_PROXY_IP;

if (TRUSTED_PROXY_IP) {
    app.set("trust proxy", TRUSTED_PROXY_IP);
} else {
    app.set("trust proxy", false);
}

// Frontend origin configuration
const FRONTEND_URL =
    process.env.FRONTEND_URL ||
    "http://localhost:3000";

// Disable framework disclosure
app.disable("x-powered-by");

// Security middleware
app.use(helmet());

// CORS configuration
app.use(cors({
    origin: FRONTEND_URL,
    credentials: true,
    methods: [
        "GET",
        "POST",
        "PUT",
        "PATCH",
        "DELETE",
        "OPTIONS"
    ],
    allowedHeaders: [
        "Content-Type",
        "Authorization"
    ]
}));

// Request body size restriction
app.use(express.json({
    limit: "10kb"
}));

app.use(cookieParser());

app.use(sessionMiddleware);

// Application routes
app.use("/api/devices", deviceRoutes);
app.use("/api/security", securityRoutes);
app.use("/api/auth", authRoutes);
app.use("/api/mfa", mfaRoutes);

// Root endpoint
app.get("/", (req, res) => {

    res.json({
        project: "AuthShield AI",
        status: "Backend running successfully"
    });

});

// Backend health monitoring
app.get("/api/health", async (req, res) => {

    res.set("Cache-Control", "no-store");

    const mongoConnected =
        mongoose.connection.readyState === 1;

    let redisConnected = false;

    try {

        redisConnected =
            redisClient.isReady &&
            await redisClient.ping() === "PONG";

    } catch {

        redisConnected = false;

    }

    const healthy =
        mongoConnected && redisConnected;

    res.status(healthy ? 200 : 503).json({

        project: "AuthShield AI",

        backend: "Running",

        mongodb: mongoConnected
            ? "Connected"
            : "Disconnected",

        redis: redisConnected
            ? "Connected"
            : "Disconnected",

        status: healthy
            ? "Healthy"
            : "Degraded"

    });

});

// Export Express application for testing
module.exports = app;
