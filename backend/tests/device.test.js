require("./setup");

process.env.EMAIL_ALERTS_ENABLED = "false";

const { describe, test, before, after } = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("crypto");
const request = require("supertest");
const mongoose = require("mongoose");
const { authenticator } = require("otplib");

const connectDB = require("../config/db");

const {
    redisClient,
    connectRedis
} = require("../config/redis");

const User = require("../models/User");
const LoginEvent = require("../models/LoginEvent");
const TrustedDevice = require("../models/TrustedDevice");

const {
    decryptSecret
} = require("../services/mfaService");

const {
    generateDeviceId,
    hashDeviceId,
    getDeviceId,
    checkDevice,
    registerDevice
} = require("../services/deviceService");

const app = require("../app");

const runId = crypto.randomUUID();

const email = `device-${runId}@example.test`;
const otherEmail = `other-device-${runId}@example.test`;

const password = "AuthShield-Device-Test-2026!";
const origin = "http://localhost:3000";

const agent = request.agent(app);
const otherAgent = request.agent(app);

const originalFetch = global.fetch;

let userId;
let otherUserId;
let secret;
let deviceId;
let deviceToken;
let deviceCookie;
let riskLevel = "LOW";


// Generate a fresh OTP
async function freshOTP() {

    const user = await User.findById(userId)
        .select("+mfaLastUsedStep");

    const nextStep =
        ((user.mfaLastUsedStep ?? -1) + 1) * 30000;

    const waitTime = Math.max(
        0,
        nextStep - Date.now() + 250
    );

    if (waitTime > 0) {
        await new Promise(resolve =>
            setTimeout(resolve, waitTime)
        );
    }

    const remaining = 30000 - (Date.now() % 30000);

    if (remaining < 5000) {
        await new Promise(resolve =>
            setTimeout(resolve, remaining + 250)
        );
    }

    return authenticator.generate(secret);
}


// Prepare isolated test environment
before(async () => {

    assert.equal(process.env.NODE_ENV, "test");

    assert.match(
        process.env.MFA_ENCRYPTION_KEY || "",
        /^[a-fA-F0-9]{64}$/
    );

    await connectDB();

    assert.equal(
        mongoose.connection.name,
        "authshield_test"
    );

    await User.init();
    await TrustedDevice.init();
    await connectRedis();

    global.fetch = async (url) => {

        if (
            String(url) !==
            `${process.env.AI_ENGINE_URL}/predict`
        ) {
            throw new Error("Unexpected HTTP request");
        }

        const scores = {
            LOW: 10,
            MEDIUM: 45,
            HIGH: 85
        };

        return new Response(JSON.stringify({
            riskScore: scores[riskLevel],
            riskLevel,
            isAnomaly: riskLevel === "HIGH",
            anomalyScore: 0,
            recommendation:
                riskLevel === "HIGH" ? "BLOCK" :
                riskLevel === "MEDIUM" ? "REQUIRE_MFA" :
                "ALLOW",
            algorithm: "Isolation Forest"
        }), {
            status: 200,
            headers: {
                "Content-Type": "application/json"
            }
        });

    };

    // Register first user
    const registration = await agent
        .post("/api/auth/register")
        .send({
            name: "Device Test User",
            email,
            password
        });

    assert.equal(registration.status, 201);

    const user = await User.findOne({ email });

    assert.ok(user);

    userId = user._id;

    // Register second user for IDOR testing
    const otherRegistration = await otherAgent
        .post("/api/auth/register")
        .send({
            name: "Other Device Test User",
            email: otherEmail,
            password
        });

    assert.equal(otherRegistration.status, 201);

    const otherUser = await User.findOne({
        email: otherEmail
    });

    assert.ok(otherUser);

    otherUserId = otherUser._id;

    // Authenticate both users
    const login = await agent
        .post("/api/auth/login")
        .send({ email, password });

    assert.equal(login.status, 200);
    assert.equal(login.body.authenticated, true);

    const otherLogin = await otherAgent
        .post("/api/auth/login")
        .send({
            email: otherEmail,
            password
        });

    assert.equal(otherLogin.status, 200);
    assert.equal(otherLogin.body.authenticated, true);

    // Enable MFA for first user
    const setup = await agent
        .post("/api/mfa/setup")
        .set("Origin", origin)
        .send({ password });

    assert.equal(setup.status, 200);

    const pendingUser = await User.findById(userId)
        .select("+mfaPendingSecret");

    secret = decryptSecret(
        pendingUser.mfaPendingSecret
    );

    const token = await freshOTP();

    const enable = await agent
        .post("/api/mfa/enable")
        .set("Origin", origin)
        .send({ token });

    assert.equal(enable.status, 200);

});


// Clean up test records
after(async () => {

    global.fetch = originalFetch;

    try {

        if (
            mongoose.connection.readyState === 1 &&
            mongoose.connection.name === "authshield_test"
        ) {

            const emails = [email, otherEmail];

            const hashes = emails.map(value =>
                crypto.createHash("sha256")
                    .update(value)
                    .digest("hex")
            );

            const ids = [
                userId,
                otherUserId
            ].filter(Boolean);

            await LoginEvent.deleteMany({
                emailHash: { $in: hashes }
            });

            await TrustedDevice.deleteMany({
                userId: { $in: ids }
            });

            await User.deleteMany({
                email: { $in: emails }
            });

            if (redisClient.isReady) {

                for (const hash of hashes) {

                    await redisClient.del(
                        `login:failed:${hash}`
                    );

                }

                for (const id of ids) {

                    await redisClient.del(
                        `mfa:setup:${id}`
                    );

                    await redisClient.del(
                        `mfa:verify:${id}`
                    );

                }

            }

        }

    } finally {

        try {

            if (redisClient.isOpen) {
                await redisClient.quit();
            }

        } finally {

            await mongoose.disconnect();

        }

    }

});


describe("AuthShield AI Trusted Device Tests", {
    concurrency: false
}, () => {


    test("DEV-01: Reject unauthenticated device access", async () => {

        const res = await request(app)
            .get("/api/devices");

        assert.equal(res.status, 401);

    });


    test("DEV-02: Reject unauthenticated device revocation", async () => {

        const id = new mongoose.Types.ObjectId();

        const res = await request(app)
            .delete(`/api/devices/${id}`)
            .set("Origin", origin);

        assert.equal(res.status, 401);

    });


    test("DEV-03: No trusted device before TOTP login", async () => {

        const count = await TrustedDevice.countDocuments({
            userId
        });

        assert.equal(count, 0);

    });


    test("DEV-04: Register device after successful MFA", async () => {

        const logout = await agent
            .post("/api/auth/logout")
            .set("Origin", origin);

        assert.equal(logout.status, 200);

        const token = await freshOTP();

        const res = await agent
            .post("/api/auth/login")
            .send({
                email,
                password,
                token
            });

        assert.equal(res.status, 200);
        assert.equal(res.body.authenticated, true);

        assert.equal(
            res.body.authenticationMethod,
            "TOTP"
        );

        const device = await TrustedDevice.findOne({
            userId
        });

        assert.ok(device);
        assert.equal(device.trusted, true);

        deviceId = device._id.toString();

        deviceCookie = res.headers["set-cookie"]
            ?.find(cookie =>
                cookie.startsWith("authshield.device=")
            );

        assert.ok(deviceCookie);

        deviceToken = deviceCookie
            .split(";")[0]
            .split("=")[1];

    });


    test("DEV-05: Verify device cookie security", () => {

        assert.match(deviceCookie, /HttpOnly/i);
        assert.match(deviceCookie, /SameSite=Lax/i);
        assert.match(deviceCookie, /Path=\//i);

        assert.match(
            deviceToken,
            /^[a-f0-9]{64}$/
        );

    });


    test("DEV-06: Verify hashed device token storage", async () => {

        const device = await TrustedDevice
            .findById(deviceId)
            .select("+deviceHash");

        assert.ok(device.deviceHash);

        assert.notEqual(
            device.deviceHash,
            deviceToken
        );

        assert.equal(
            device.deviceHash,
            hashDeviceId(deviceToken)
        );

        const publicDevice =
            await TrustedDevice.findById(deviceId);

        assert.equal(
            publicDevice.deviceHash,
            undefined
        );

    });


    test("DEV-07: Verify device expiration period", async () => {

        const device =
            await TrustedDevice.findById(deviceId);

        const duration =
            device.expiresAt.getTime() -
            device.firstSeen.getTime();

        assert.equal(
            duration,
            30 * 24 * 60 * 60 * 1000
        );

    });


    test("DEV-08: Recognize existing trusted device", async () => {

        const result = await checkDevice({
            cookies: {
                "authshield.device": deviceToken
            }
        }, userId);

        assert.equal(result.isNewDevice, 0);
        assert.equal(result.trusted, true);

    });


    test("DEV-09: Detect unknown device", async () => {

        const result = await checkDevice({
            cookies: {
                "authshield.device": generateDeviceId()
            }
        }, userId);

        assert.equal(result.isNewDevice, 1);
        assert.equal(result.trusted, false);

    });


    test("DEV-10: Reject malformed device cookie", async () => {

        const req = {
            cookies: {
                "authshield.device": "invalid-token"
            }
        };

        assert.equal(getDeviceId(req), null);

        const result = await checkDevice(req, userId);

        assert.equal(result.isNewDevice, 1);
        assert.equal(result.trusted, false);

    });


    test("DEV-11: Update existing device last seen", async () => {

        const oldDate = new Date(
            Date.now() - 60000
        );

        await TrustedDevice.updateOne(
            { _id: deviceId },
            {
                $set: {
                    lastSeen: oldDate
                }
            }
        );

        const req = {
            cookies: {
                "authshield.device": deviceToken
            },
            ip: "127.0.0.1",
            get: () => "AuthShield Test Browser"
        };

        const res = {
            cookie: () => {
                assert.fail(
                    "Existing device should not issue new cookie"
                );
            }
        };

        await registerDevice(req, res, userId);

        const updated =
            await TrustedDevice.findById(deviceId);

        assert.ok(
            updated.lastSeen.getTime() >
            oldDate.getTime()
        );

        assert.equal(
            updated.userAgent,
            "AuthShield Test Browser"
        );

        assert.equal(
            await TrustedDevice.countDocuments({
                userId
            }),
            1
        );

    });


    test("DEV-12: Retrieve active trusted devices", async () => {

        const res = await agent
            .get("/api/devices");

        assert.equal(res.status, 200);
        assert.equal(res.body.totalDevices, 1);

        assert.equal(
            res.body.devices[0]._id,
            deviceId
        );

        assert.equal(
            res.body.devices[0].deviceHash,
            undefined
        );

    });


    test("DEV-13: Prevent cross-user device visibility", async () => {

        const res = await otherAgent
            .get("/api/devices");

        assert.equal(res.status, 200);
        assert.equal(res.body.totalDevices, 0);

        assert.equal(res.body.devices.length, 0);

    });


    test("DEV-14: Prevent cross-user device trust", async () => {

        const result = await checkDevice({
            cookies: {
                "authshield.device": deviceToken
            }
        }, otherUserId);

        assert.equal(result.isNewDevice, 1);
        assert.equal(result.trusted, false);

    });


    test("DEV-15: Prevent IDOR device revocation", async () => {

        const res = await otherAgent
            .delete(`/api/devices/${deviceId}`)
            .set("Origin", origin);

        assert.equal(res.status, 404);

        const device =
            await TrustedDevice.findById(deviceId);

        assert.equal(device.trusted, true);
        assert.equal(device.revokedAt, null);

    });


    test("DEV-16: Reject untrusted revocation origin", async () => {

        const res = await agent
            .delete(`/api/devices/${deviceId}`)
            .set("Origin", "https://untrusted.example");

        assert.equal(res.status, 403);

    });


    test("DEV-17: Reject invalid device ID", async () => {

        const res = await agent
            .delete("/api/devices/invalid-id")
            .set("Origin", origin);

        assert.equal(res.status, 400);

    });


    test("DEV-18: Revoke trusted device", async () => {

        const res = await agent
            .delete(`/api/devices/${deviceId}`)
            .set("Origin", origin);

        assert.equal(res.status, 200);

        const device =
            await TrustedDevice.findById(deviceId);

        assert.equal(device.trusted, false);
        assert.ok(device.revokedAt);

    });


    test("DEV-19: Reject revoked device as trusted", async () => {

        const result = await checkDevice({
            cookies: {
                "authshield.device": deviceToken
            }
        }, userId);

        assert.equal(result.isNewDevice, 1);
        assert.equal(result.trusted, false);

        const res = await agent
            .get("/api/devices");

        assert.equal(res.status, 200);
        assert.equal(res.body.totalDevices, 0);

    });


    test("DEV-20: Reject repeated device revocation", async () => {

        const res = await agent
            .delete(`/api/devices/${deviceId}`)
            .set("Origin", origin);

        assert.equal(res.status, 404);

    });


    test("DEV-21: Reject expired trusted device", async () => {

        const expiredToken = generateDeviceId();

        await TrustedDevice.create({
            userId,
            deviceHash: hashDeviceId(expiredToken),
            deviceName: "Expired Test Device",
            trusted: true,
            expiresAt: new Date(Date.now() - 1000),
            revokedAt: null
        });

        const result = await checkDevice({
            cookies: {
                "authshield.device": expiredToken
            }
        }, userId);

        assert.equal(result.isNewDevice, 1);
        assert.equal(result.trusted, false);

        const res = await agent
            .get("/api/devices");

        assert.equal(res.status, 200);
        assert.equal(res.body.totalDevices, 0);

    });


    test("DEV-22: Verify random device identifiers", () => {

        const tokens = Array.from(
            { length: 100 },
            () => generateDeviceId()
        );

        assert.equal(
            new Set(tokens).size,
            100
        );

        for (const token of tokens) {

            assert.match(
                token,
                /^[a-f0-9]{64}$/
            );

        }

    });


    test("DEV-23: Block high-risk login with valid OTP", async () => {

        const token = await freshOTP();

        const previous = await User.findById(userId)
            .select("+mfaLastUsedStep");

        riskLevel = "HIGH";

        try {

            const loginAgent = request.agent(app);

            const res = await loginAgent
                .post("/api/auth/login")
                .send({
                    email,
                    password,
                    token
                });

            assert.equal(res.status, 403);

            assert.notEqual(
                res.body.authenticated,
                true
            );

            const me = await loginAgent
                .get("/api/auth/me");

            assert.equal(me.status, 401);

            const updated = await User.findById(userId)
                .select("+mfaLastUsedStep");

            assert.equal(
                updated.mfaLastUsedStep,
                previous.mfaLastUsedStep
            );

        } finally {

            riskLevel = "LOW";

        }

    });


    test("DEV-24: Require MFA for medium-risk login", async () => {

        riskLevel = "MEDIUM";

        try {

            const loginAgent = request.agent(app);

            const challenge = await loginAgent
                .post("/api/auth/login")
                .send({ email, password });

            assert.equal(challenge.status, 200);
            assert.equal(challenge.body.mfaRequired, true);
            assert.equal(challenge.body.authenticated, false);

            const beforeMFA = await loginAgent
                .get("/api/auth/me");

            assert.equal(beforeMFA.status, 401);

            const token = await freshOTP();

            const res = await loginAgent
                .post("/api/auth/login")
                .send({
                    email,
                    password,
                    token
                });

            assert.equal(res.status, 200);
            assert.equal(res.body.authenticated, true);

            assert.equal(
                res.body.authenticationMethod,
                "TOTP"
            );

        } finally {

            riskLevel = "LOW";

        }

    });

});