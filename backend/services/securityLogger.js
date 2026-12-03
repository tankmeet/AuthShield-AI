
const logger = require("../config/logger");

const EVENT_LEVELS = Object.freeze({

    LOGIN_SUCCESS: "info",

    LOGIN_FAILED: "warn",

    LOGIN_BLOCKED: "warn",

    ACCOUNT_RATE_LIMITED: "warn",

    REGISTRATION_SUCCESS: "info",

    EMAIL_VERIFICATION_SUCCESS: "info",

    EMAIL_VERIFICATION_FAILED: "warn",

    MFA_SUCCESS: "info",

    MFA_FAILED: "warn",

    MFA_ENABLED: "info",

    MFA_DISABLED: "warn",

    RECOVERY_CODE_USED: "warn",

    LOGOUT_SUCCESS: "info",

    NEW_DEVICE: "info",

    DEVICE_REVOKED: "warn",

    HIGH_RISK_LOGIN: "warn",

    IMPOSSIBLE_TRAVEL: "warn",

    AI_ENGINE_UNAVAILABLE: "error"

});

function logSecurityEvent(event, details = {}) {

    if (!Object.hasOwn(EVENT_LEVELS, event)) {

        logger.warn("Unknown security event");

        return;

    }

    const safeDetails = {

        event,

        category: "SECURITY",

        requestId:
    typeof details.requestId === "string" &&
    /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/i
        .test(details.requestId)
        ? details.requestId
        : null,

userId:
    details.userId &&
    /^[a-f0-9]{24}$/i.test(String(details.userId))
        ? String(details.userId)
        : null,

        riskLevel:
            ["LOW", "MEDIUM", "HIGH", "UNASSESSED"]
                .includes(details.riskLevel)
                ? details.riskLevel
                : null,

        riskScore:
            Number.isFinite(details.riskScore) &&
            details.riskScore >= 0 &&
            details.riskScore <= 100
                ? details.riskScore
                : null,

        authenticationMethod:
            ["PASSWORD", "TOTP", "RECOVERY_CODE"]
                .includes(details.authenticationMethod)
                ? details.authenticationMethod
                : null,

        failedAttempts:
            Number.isSafeInteger(details.failedAttempts) &&
            details.failedAttempts >= 0
                ? details.failedAttempts
                : null

    };

    logger.log(

        EVENT_LEVELS[event],

        event,

        safeDetails

    );

}

module.exports = {

    logSecurityEvent

};
