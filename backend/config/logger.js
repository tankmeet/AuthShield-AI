
const winston = require("winston");

const ALLOWED_FIELDS = new Set([
    "level",
    "message",
    "timestamp",
    "service",
    "environment",
    "event",
    "category",
    "requestId",
    "userId",
    "method",
    "route",
    "statusCode",
    "responseTimeMs",
    "riskLevel",
    "riskScore",
    "authenticationMethod",
    "failedAttempts",
    "isAnomaly",
    "recommendation",
    "algorithm",
    "travelAssessed",
    "impossibleTravel",
    "locationAvailable",
    "knownDevice",
    "trustedDevice"
]);

const SAFE_MESSAGES = new Set([
    "HTTP request completed",
    "HTTP request rejected",
    "HTTP request failed",
    "Device and travel assessment completed",
    "Risk evaluation failed",
    "AI risk assessment completed",
    "Login event persistence failed",
    "Unknown security event"
]);

const safeFormat = winston.format((info) => {

    for (const key of Object.keys(info)) {

        if (!ALLOWED_FIELDS.has(key)) {
            delete info[key];
        }
    }

    // Never retain arbitrary error messages.
    if (
        typeof info.message !== "string" ||
        (
            !SAFE_MESSAGES.has(info.message) &&
            !(
                typeof info.event === "string" &&
                info.message === info.event &&
                /^[A-Z_]{3,64}$/.test(info.event)
            )
        )
    ) {
        info.message = "Application event";
    }

    // Remove nested objects and arrays.
    for (const key of Object.keys(info)) {

        if (
            info[key] !== null &&
            typeof info[key] === "object"
        ) {
            delete info[key];
        }
    }

    if (
        info.requestId != null &&
        !/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/i
            .test(String(info.requestId))
    ) {
        info.requestId = null;
    }

    if (
        info.userId != null &&
        !/^[a-f0-9]{24}$/i.test(String(info.userId))
    ) {
        info.userId = null;
    }

    if (
        info.route != null &&
        !/^(UNMATCHED|\/[a-zA-Z0-9_/:.-]*)$/
            .test(String(info.route))
    ) {
        info.route = "REDACTED";
    }

    return info;
});

const logger = winston.createLogger({

    level: process.env.LOG_LEVEL || "info",

    defaultMeta: {
        service: "authshield-backend",
        environment:
            process.env.NODE_ENV || "development"
    },

    format: winston.format.combine(

        safeFormat(),

        winston.format.timestamp(),

        winston.format.json()

    ),

    transports: [
        new winston.transports.Console()
    ],

    exitOnError: false

});

module.exports = logger;
