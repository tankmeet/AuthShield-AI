
const crypto = require("crypto");
const TrustedDevice = require("../models/TrustedDevice");

const DEVICE_COOKIE = "authshield.device";

const DEVICE_EXPIRY =
    30 * 24 * 60 * 60 * 1000;

// Generate a secure random device identifier
function generateDeviceId() {
    return crypto.randomBytes(32).toString("hex");
}

// Hash the device identifier before database storage
function hashDeviceId(deviceId) {
    return crypto
        .createHash("sha256")
        .update(deviceId)
        .digest("hex");
}

// Read and validate the device cookie
function getDeviceId(req) {
    const deviceId = req.cookies?.[DEVICE_COOKIE];

    if (
        typeof deviceId !== "string" ||
        !/^[a-f0-9]{64}$/.test(deviceId)
    ) {
        return null;
    }

    return deviceId;
}

// Check whether the browser is a known trusted device
async function checkDevice(req, userId) {
    const deviceId = getDeviceId(req);

    if (!deviceId || !userId) {
        return {
            isNewDevice: 1,
            trusted: false
        };
    }

    const device = await TrustedDevice.findOne({
        userId,
        deviceHash: hashDeviceId(deviceId),
        trusted: true,
        revokedAt: null,
        expiresAt: { $gt: new Date() }
    });

    return {
        isNewDevice: device ? 0 : 1,
        trusted: Boolean(device)
    };
}

// Register or update a device after successful MFA
async function registerDevice(req, res, userId) {
    let deviceId = getDeviceId(req);

    const existingDevice = deviceId
        ? await TrustedDevice.findOne({
            userId,
            deviceHash: hashDeviceId(deviceId),
            trusted: true,
            revokedAt: null,
            expiresAt: { $gt: new Date() }
        })
        : null;

    const userAgent = (
        req.get("user-agent") || "Unknown"
    ).slice(0, 512);

    const now = new Date();

    if (existingDevice) {
        existingDevice.lastSeen = now;
        existingDevice.ipAddress = req.ip || "Unknown";
        existingDevice.userAgent = userAgent;

        await existingDevice.save();

        return;
    }

    deviceId = generateDeviceId();

    await TrustedDevice.create({
        userId,
        deviceHash: hashDeviceId(deviceId),
        userAgent,
        ipAddress: req.ip || "Unknown",
        deviceName: "Browser Device",
        trusted: true,
        firstSeen: now,
        lastSeen: now,
        expiresAt: new Date(
            now.getTime() + DEVICE_EXPIRY
        ),
        revokedAt: null
    });

    res.cookie(DEVICE_COOKIE, deviceId, {
        httpOnly: true,
        secure: process.env.NODE_ENV === "production",
        sameSite: "lax",
        maxAge: DEVICE_EXPIRY,
        path: "/"
    });
}

module.exports = {
    generateDeviceId,
    hashDeviceId,
    getDeviceId,
    checkDevice,
    registerDevice
};
