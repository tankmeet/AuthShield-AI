require("./setup");

process.env.EMAIL_ALERTS_ENABLED = "false";

const TrustedDevice = require("../models/TrustedDevice");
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

const {
    decryptSecret
} = require("../services/mfaService");

const app = require("../app");

const email = `mfa-${crypto.randomUUID()}@example.test`;
const password = "AuthShield-MFA-Test-2026!";
const origin = "http://localhost:3000";

const agent = request.agent(app);

const originalFetch = global.fetch;

let userId;
let secret;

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
    await connectRedis();

    global.fetch = async (url) => {

        if (
            String(url) !==
            `${process.env.AI_ENGINE_URL}/predict`
        ) {
            throw new Error("Unexpected HTTP request");
        }

        return new Response(JSON.stringify({
            riskScore: 10,
            riskLevel: "LOW",
            isAnomaly: false,
            anomalyScore: 0,
            recommendation: "ALLOW",
            algorithm: "Isolation Forest"
        }), {
            status: 200,
            headers: {
                "Content-Type": "application/json"
            }
        });

    };

    const registration = await agent
        .post("/api/auth/register")
        .send({
            name: "MFA Test User",
            email,
            password
        });

    assert.equal(registration.status, 201);

    const user = await User.findOne({ email });

    assert.ok(user);

    userId = user._id;

    const login = await agent
        .post("/api/auth/login")
        .send({ email, password });

    assert.equal(login.status, 200);
    assert.equal(login.body.authenticated, true);

});

after(async () => {

    global.fetch = originalFetch;

    try {

        if (
            mongoose.connection.readyState === 1 &&
            mongoose.connection.name === "authshield_test"
        ) {

            const emailHash = crypto
                .createHash("sha256")
                .update(email)
                .digest("hex");

            await LoginEvent.deleteMany({ emailHash });

            if (userId) {
    await TrustedDevice.deleteMany({ userId });
}

            await User.deleteOne({ email });

            if (redisClient.isReady) {

                await redisClient.del(
                    `login:failed:${emailHash}`
                );

                if (userId) {

                    await redisClient.del(
                        `mfa:setup:${userId}`
                    );

                    await redisClient.del(
                        `mfa:verify:${userId}`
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

describe("AuthShield AI MFA Tests", {
    concurrency: false
}, () => {

    test("MFA-01: Reject unauthenticated setup", async () => {

        const res = await request(app)
            .post("/api/mfa/setup")
            .set("Origin", origin)
            .send({ password });

        assert.equal(res.status, 401);

    });


    test("MFA-02: Reject untrusted origin", async () => {

        const res = await agent
            .post("/api/mfa/setup")
            .set("Origin", "https://untrusted.example")
            .send({ password });

        assert.equal(res.status, 403);

    });


    test("MFA-03: Reject missing password", async () => {

        const res = await agent
            .post("/api/mfa/setup")
            .set("Origin", origin)
            .send({});

        assert.equal(res.status, 400);

    });


    test("MFA-04: Reject incorrect password", async () => {

        const res = await agent
            .post("/api/mfa/setup")
            .set("Origin", origin)
            .send({
                password: "IncorrectPassword"
            });

        assert.equal(res.status, 401);

    });


    test("MFA-05: Generate valid QR code", async () => {

        const res = await agent
            .post("/api/mfa/setup")
            .set("Origin", origin)
            .send({ password });

        assert.equal(res.status, 200);

        assert.ok(
            res.body.qrCode.startsWith(
                "data:image/png;base64,"
            )
        );

        assert.equal(res.body.expiresIn, 600);

        assert.equal(res.body.secret, undefined);

    });


    test("MFA-06: Store encrypted pending secret", async () => {

        const user = await User.findById(userId)
            .select("+mfaPendingSecret");

        assert.ok(user.mfaPendingSecret);

        secret = decryptSecret(
            user.mfaPendingSecret
        );

        assert.ok(secret);

        assert.notEqual(
            user.mfaPendingSecret,
            secret
        );

        assert.equal(user.mfaEnabled, false);

    });


    test("MFA-07: Verify setup expiration", async () => {

        const user = await User.findById(userId);

        const remaining =
            user.mfaPendingExpiresAt.getTime() -
            Date.now();

        assert.ok(remaining > 0);
        assert.ok(remaining <= 600000);

    });


    test("MFA-08: Reject invalid OTP format", async () => {

        const res = await agent
            .post("/api/mfa/enable")
            .set("Origin", origin)
            .send({
                token: "abc123"
            });

        assert.equal(res.status, 400);

    });


    test("MFA-09: Reject incorrect OTP", async () => {

        const validToken =
            authenticator.generate(secret);

        const invalidToken =
            validToken === "000000"
                ? "111111"
                : "000000";

        const res = await agent
            .post("/api/mfa/enable")
            .set("Origin", origin)
            .send({
                token: invalidToken
            });

        assert.equal(res.status, 400);

    });


    test("MFA-10: Enable MFA with valid OTP", async () => {

        // Avoid generating an OTP just before expiry.
        const remaining =
            30000 - (Date.now() % 30000);

        if (remaining < 3000) {

            await new Promise(resolve =>
                setTimeout(resolve, remaining + 200)
            );

        }

        const token =
            authenticator.generate(secret);

        const res = await agent
            .post("/api/mfa/enable")
            .set("Origin", origin)
            .send({ token });

        assert.equal(res.status, 200);
        assert.equal(res.body.mfaEnabled, true);

        const user = await User.findById(userId)
            .select("+mfaSecret +mfaPendingSecret");

        assert.equal(user.mfaEnabled, true);

        assert.ok(user.mfaSecret);

        assert.notEqual(user.mfaSecret, secret);

        assert.equal(user.mfaPendingSecret, null);

        assert.equal(user.mfaPendingExpiresAt, null);

    });

    // MFA-11
test("MFA-11: Verify MFA status", async () => {

    const res = await agent
        .get("/api/mfa/status");

    assert.equal(res.status, 200);
    assert.equal(res.body.mfaEnabled, true);
    assert.ok(res.body.mfaVerifiedAt);

});


// MFA-12
test("MFA-12: Reject duplicate MFA setup", async () => {

    const res = await agent
        .post("/api/mfa/setup")
        .set("Origin", origin)
        .send({ password });

    assert.equal(res.status, 409);

});


// MFA-13
test("MFA-13: Reject unauthorized MFA activation", async () => {

    const res = await agent
        .post("/api/mfa/enable")
        .set("Origin", "https://untrusted.example")
        .send({ token: "123456" });

    assert.equal(res.status, 403);

});


// MFA-14
test("MFA-14: Logout before MFA login testing", async () => {

    const res = await agent
        .post("/api/auth/logout")
        .set("Origin", origin);

    assert.equal(res.status, 200);

});


// MFA-15
test("MFA-15: Require OTP during login", async () => {

    const res = await agent
        .post("/api/auth/login")
        .send({ email, password });

    assert.equal(res.status, 200);
    assert.equal(res.body.mfaRequired, true);
    assert.equal(res.body.authenticated, false);

});


// MFA-16
test("MFA-16: Prevent session creation without OTP", async () => {

    const res = await agent
        .get("/api/auth/me");

    assert.equal(res.status, 401);

});


// MFA-17
test("MFA-17: Reject expired OTP", async () => {

    const now = Date.now();

    const previous = authenticator.clone();

    previous.options = {
        epoch: now - 30000,
        window: 0
    };

    const current = authenticator.clone();

    current.options = {
        epoch: now,
        window: 0
    };

    const expiredToken = previous.generate(secret);

    assert.notEqual(
        expiredToken,
        current.generate(secret)
    );

    const res = await agent
        .post("/api/auth/login")
        .send({
            email,
            password,
            token: expiredToken
        });

    assert.equal(res.status, 401);

});


// MFA-18
test("MFA-18: Accept valid OTP login", async () => {

    const user = await User.findById(userId)
        .select("+mfaLastUsedStep");

    const nextStepTime =
        (user.mfaLastUsedStep + 1) * 30000;

    const waitTime = Math.max(
        0,
        nextStepTime - Date.now() + 250
    );

    if (waitTime > 0) {

        await new Promise(resolve =>
            setTimeout(resolve, waitTime)
        );

    }

    const remaining =
        30000 - (Date.now() % 30000);

    if (remaining < 5000) {

        await new Promise(resolve =>
            setTimeout(resolve, remaining + 250)
        );

    }

    const token = authenticator.generate(secret);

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

});


// MFA-19
test("MFA-19: Reject replayed OTP", async () => {

    const user = await User.findById(userId)
        .select("+mfaLastUsedStep");

    const generator = authenticator.clone();

    generator.options = {
        epoch: user.mfaLastUsedStep * 30000 + 1000,
        window: 0
    };

    const token = generator.generate(secret);

    const res = await request(app)
        .post("/api/auth/login")
        .send({
            email,
            password,
            token
        });

    assert.equal(res.status, 401);

});


// MFA-20
test("MFA-20: Prevent concurrent OTP reuse", async () => {

    const user = await User.findById(userId)
        .select("+mfaLastUsedStep");

    const waitTime = Math.max(
        0,
        (user.mfaLastUsedStep + 1) * 30000
        - Date.now() + 250
    );

    if (waitTime > 0) {

        await new Promise(resolve =>
            setTimeout(resolve, waitTime)
        );

    }

    const remaining =
        30000 - (Date.now() % 30000);

    if (remaining < 5000) {

        await new Promise(resolve =>
            setTimeout(resolve, remaining + 250)
        );

    }

    const token = authenticator.generate(secret);

    const results = await Promise.all([

        request(app)
            .post("/api/auth/login")
            .send({ email, password, token }),

        request(app)
            .post("/api/auth/login")
            .send({ email, password, token })

    ]);

    const successful = results.filter(
        res =>
            res.status === 200 &&
            res.body.authenticated === true
    );

    const rejected = results.filter(
        res => res.status === 401
    );

    assert.equal(successful.length, 1);
    assert.equal(rejected.length, 1);

});

});