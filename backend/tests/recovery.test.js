require("./setup");

process.env.EMAIL_ALERTS_ENABLED = "false";

const { describe, test, before, after } = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("crypto");
const request = require("supertest");
const mongoose = require("mongoose");
const argon2 = require("argon2");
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
    generateRecoveryCodes,
    normalizeRecoveryCode,
    hashRecoveryCodes,
    verifyRecoveryCode
} = require("../services/recoveryService");

const app = require("../app");

const email = `recovery-${crypto.randomUUID()}@example.test`;
const password = "AuthShield-Recovery-Test-2026!";
const origin = "http://localhost:3000";

const agent = request.agent(app);
const originalFetch = global.fetch;

let userId;
let secret;
let recoveryCodes = [];
let newRecoveryCodes = [];
let riskLevel = "LOW";

const emailHash = crypto
    .createHash("sha256")
    .update(email)
    .digest("hex");


// Generate an unused OTP safely
async function freshOTP() {

    const user = await User.findById(userId)
        .select("+mfaLastUsedStep");

    const nextStepTime =
        ((user.mfaLastUsedStep ?? -1) + 1) * 30000;

    const waitTime = Math.max(
        0,
        nextStepTime - Date.now() + 250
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


// Generate a code that is not in either issued set
function invalidRecoveryCode() {

    let code;

    do {
        code = generateRecoveryCodes()[0];
    } while (
        recoveryCodes.includes(code) ||
        newRecoveryCodes.includes(code)
    );

    return code;
}


// Test environment setup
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

    const registration = await agent
        .post("/api/auth/register")
        .send({
            name: "Recovery Test User",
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
    assert.equal(enable.body.mfaEnabled, true);

});


// Test environment cleanup
after(async () => {

    global.fetch = originalFetch;

    try {

        if (
            mongoose.connection.readyState === 1 &&
            mongoose.connection.name === "authshield_test"
        ) {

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


describe("AuthShield AI Recovery Security Tests", {
    concurrency: false
}, () => {


    test("REC-01: Reject unauthenticated generation", async () => {

        const res = await request(app)
            .post("/api/mfa/recovery/generate")
            .set("Origin", origin)
            .send({
                password,
                token: "123456"
            });

        assert.equal(res.status, 401);

    });


    test("REC-02: Reject untrusted origin", async () => {

        const res = await agent
            .post("/api/mfa/recovery/generate")
            .set("Origin", "https://untrusted.example")
            .send({
                password,
                token: "123456"
            });

        assert.equal(res.status, 403);

    });


    test("REC-03: Reject incorrect password", async () => {

        const res = await agent
            .post("/api/mfa/recovery/generate")
            .set("Origin", origin)
            .send({
                password: "WrongPassword",
                token: "123456"
            });

        assert.equal(res.status, 401);

    });


    test("REC-04: Reject invalid OTP", async () => {

        const token = await freshOTP();

        const invalidToken =
            token === "000000" ? "111111" : "000000";

        const res = await agent
            .post("/api/mfa/recovery/generate")
            .set("Origin", origin)
            .send({
                password,
                token: invalidToken
            });

        assert.equal(res.status, 401);

    });


    test("REC-05: Generate ten unique recovery codes", async () => {

        const token = await freshOTP();

        const res = await agent
            .post("/api/mfa/recovery/generate")
            .set("Origin", origin)
            .send({ password, token });

        assert.equal(res.status, 200);
        assert.equal(res.body.totalCodes, 10);

        recoveryCodes = res.body.recoveryCodes;

        assert.equal(recoveryCodes.length, 10);
        assert.equal(new Set(recoveryCodes).size, 10);

        assert.match(
            res.headers["cache-control"],
            /no-store/
        );

    });


    test("REC-06: Verify recovery code format", () => {

        for (const code of recoveryCodes) {

            assert.match(
                code,
                /^[A-F0-9]{4}(-[A-F0-9]{4}){3}$/
            );

        }

    });


    test("REC-07: Verify Argon2id hashed storage", async () => {

        const user = await User.findById(userId)
            .select("+recoveryCodes");

        assert.equal(user.recoveryCodes.length, 10);

        for (let i = 0; i < recoveryCodes.length; i++) {

            const entry = user.recoveryCodes[i];

            assert.ok(
                entry.hash.startsWith("$argon2id$")
            );

            assert.equal(
                await argon2.verify(
                    entry.hash,
                    normalizeRecoveryCode(recoveryCodes[i])
                ),
                true
            );

            assert.equal(entry.used, false);
            assert.equal(entry.usedAt, null);

        }

    });


    test("REC-08: Prevent plaintext recovery code storage", async () => {

        const user = await User.findById(userId)
            .select("+recoveryCodes")
            .lean();

        const stored = JSON.stringify(user);

        for (const code of recoveryCodes) {

            assert.equal(stored.includes(code), false);

            assert.equal(
                stored.includes(normalizeRecoveryCode(code)),
                false
            );

        }

        const publicUser = await User.findById(userId);

        assert.equal(
            publicUser.recoveryCodes,
            undefined
        );

    });


    test("REC-09: Login using a valid recovery code", async () => {

        const recoveryAgent = request.agent(app);

        const res = await recoveryAgent
            .post("/api/auth/login")
            .send({
                email,
                password,
                recoveryCode: recoveryCodes[0]
            });

        assert.equal(res.status, 200);
        assert.equal(res.body.authenticated, true);

        assert.equal(
            res.body.authenticationMethod,
            "RECOVERY_CODE"
        );

        const me = await recoveryAgent
            .get("/api/auth/me");

        assert.equal(me.status, 200);

        await recoveryAgent
            .post("/api/auth/logout")
            .set("Origin", origin);

    });


    test("REC-10: Verify consumed code status", async () => {

        const user = await User.findById(userId)
            .select("+recoveryCodes");

        assert.equal(user.recoveryCodes[0].used, true);

        assert.ok(user.recoveryCodes[0].usedAt);

        assert.equal(
            user.recoveryCodes.filter(code => code.used).length,
            1
        );

    });


    test("REC-11: Reject already consumed recovery code", async () => {

        const res = await request(app)
            .post("/api/auth/login")
            .send({
                email,
                password,
                recoveryCode: recoveryCodes[0]
            });

        assert.equal(res.status, 401);

        assert.equal(res.body.authenticated === true, false);

    });


    test("REC-12: Reject invalid recovery code", async () => {

        const res = await request(app)
            .post("/api/auth/login")
            .send({
                email,
                password,
                recoveryCode: invalidRecoveryCode()
            });

        assert.equal(res.status, 401);

    });


    test("REC-13: Prevent concurrent recovery code reuse", async () => {

        const code = recoveryCodes[1];

        const results = await Promise.all([

            request(app)
                .post("/api/auth/login")
                .send({
                    email,
                    password,
                    recoveryCode: code
                }),

            request(app)
                .post("/api/auth/login")
                .send({
                    email,
                    password,
                    recoveryCode: code
                })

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

        const user = await User.findById(userId)
            .select("+recoveryCodes");

        assert.equal(user.recoveryCodes[1].used, true);

    });


    test("REC-14: Regenerate and invalidate old recovery codes", async () => {

        const token = await freshOTP();

        const res = await agent
            .post("/api/mfa/recovery/generate")
            .set("Origin", origin)
            .send({ password, token });

        assert.equal(res.status, 200);

        newRecoveryCodes = res.body.recoveryCodes;

        assert.equal(newRecoveryCodes.length, 10);

        for (const code of newRecoveryCodes) {

            assert.equal(
                recoveryCodes.includes(code),
                false
            );

        }

        const oldCodeLogin = await request(app)
            .post("/api/auth/login")
            .send({
                email,
                password,
                recoveryCode: recoveryCodes[2]
            });

        assert.equal(oldCodeLogin.status, 401);

        const user = await User.findById(userId)
            .select("+recoveryCodes");

        assert.equal(user.recoveryCodes.length, 10);

        assert.equal(
            user.recoveryCodes.every(code => !code.used),
            true
        );

    });


    test("REC-15: Reject simultaneous OTP and recovery code", async () => {

        const res = await request(app)
            .post("/api/auth/login")
            .send({
                email,
                password,
                token: "123456",
                recoveryCode: newRecoveryCodes[0]
            });

        assert.equal(res.status, 400);

    });


    test("REC-16: Validate recovery code normalization", () => {

        assert.equal(
            normalizeRecoveryCode("abcd-1234-efab-5678"),
            "ABCD1234EFAB5678"
        );

        assert.equal(normalizeRecoveryCode(null), null);
        assert.equal(normalizeRecoveryCode(1234), null);
        assert.equal(normalizeRecoveryCode("INVALID"), null);

    });


    test("REC-17: Reject invalid code hashing", async () => {

        await assert.rejects(
            () => hashRecoveryCodes(["INVALID"]),
            /Invalid recovery code/
        );

    });


    test("REC-18: Reject malformed recovery verification", async () => {

        assert.equal(
            await verifyRecoveryCode("INVALID", []),
            -1
        );

        assert.equal(
            await verifyRecoveryCode(
                newRecoveryCodes[0],
                null
            ),
            -1
        );

    });


    test("REC-19: Block high-risk recovery login", async () => {

        riskLevel = "HIGH";

        try {

            const res = await request(app)
                .post("/api/auth/login")
                .send({
                    email,
                    password,
                    recoveryCode: newRecoveryCodes[0]
                });

            assert.equal(res.status, 403);

            assert.equal(
                res.body.authenticated === true,
                false
            );

            const user = await User.findById(userId)
                .select("+recoveryCodes");

            assert.equal(
                user.recoveryCodes[0].used,
                false
            );

        } finally {

            riskLevel = "LOW";

        }

    });


    test("REC-20: Accept newly generated recovery code", async () => {

        const res = await request(app)
            .post("/api/auth/login")
            .send({
                email,
                password,
                recoveryCode: newRecoveryCodes[0]
            });

        assert.equal(res.status, 200);
        assert.equal(res.body.authenticated, true);

        assert.equal(
            res.body.authenticationMethod,
            "RECOVERY_CODE"
        );

    });

});