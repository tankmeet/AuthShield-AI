
const crypto = require("crypto");
const { redisClient } = require("../config/redis");
const { sendSecurityAlert } = require("./emailService");

const ALERT_COOLDOWN = 900;

const ALERT_TITLES = {
    HIGH_RISK: "Suspicious login blocked",
    IMPOSSIBLE_TRAVEL: "Unusual login location detected",
    NEW_DEVICE: "New device registered",
    FAILED_ATTEMPTS: "Multiple failed login attempts",
    DEVICE_REVOKED: "Trusted device revoked",
    MFA_CHANGED: "MFA configuration changed"
};

async function sendLoginAlert({
    user,
    type,
    assessment = null
}) {
    try {
        if (
            process.env.EMAIL_ALERTS_ENABLED !== "true" ||
            !user?.email ||
            !ALERT_TITLES[type]
        ) {
            return false;
        }

        const emailHash = crypto
            .createHash("sha256")
            .update(user.email.toLowerCase())
            .digest("hex");

        const cooldownKey =
            `security:alert:${emailHash}:${type}`;

        const allowed = await redisClient.set(
            cooldownKey,
            "1",
            {
                NX: true,
                EX: ALERT_COOLDOWN
            }
        );

        if (!allowed) {
            console.log("[ALERT] Cooldown active");
            return false;
        }

        const risk = assessment?.risk;
        const location = assessment?.location;
        const travel = assessment?.travel;

        const subject =
            `AuthShield AI - ${ALERT_TITLES[type]}`;

        const text = `
Dear ${user.name || "User"},

AuthShield AI detected the following security event:

Event: ${ALERT_TITLES[type]}
Time: ${new Date().toISOString()}
IP Address: ${assessment?.ipAddress || "Unknown"}
Risk Level: ${risk?.riskLevel || "Unavailable"}
Risk Score: ${risk?.riskScore ?? "Unavailable"}
Country: ${location?.country || "Unknown"}
City: ${location?.city || "Unknown"}
Impossible Travel: ${
    travel?.assessed
        ? (travel.impossibleTravel ? "Detected" : "Not detected")
        : "Not assessed"
}

If you do not recognize this activity,
please review your account security.

Never share your password or authentication codes.

Regards,
AuthShield AI Security Team
        `.trim();

        return await sendSecurityAlert({
            to: user.email,
            subject,
            text
        });

    } catch (error) {
        console.error(
    "[ALERT] Notification failed:",
    error.message
);

        return false;
    }
}

module.exports = {
    sendLoginAlert
};
