
require("./setup");

process.env.EMAIL_ALERTS_ENABLED = "false";

const {
    describe,
    test,
    before,
    after
} = require("node:test");

const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const request = require("supertest");
const mongoose = require("mongoose");
const argon2 = require("argon2");

const connectDB = require("../config/db");

const {
    redisClient,
    connectRedis
} = require("../config/redis");

const User = require("../models/User");
const LoginEvent = require("../models/LoginEvent");

const app = require("../app");


// Unique test accounts
const runId = crypto.randomUUID();

const email = `auth-${runId}@example.test`;

const missingEmail = `missing-${runId}@example.test`;

const bruteEmail = `brute-${runId}@example.test`;

const password = "AuthShield-Test-Password-2026!";

const testUser = {
    name: "AuthShield Test User",
    email,
    password
};

const origin = process.env.FRONTEND_URL || "http://localhost:3000";

const agent = request.agent(app);

let riskLevel = "LOW";

let sessionCookie;

const originalFetch = global.fetch;


// ========================================
// TEST ENVIRONMENT
// ========================================

before(async () => {

    assert.equal(process.env.NODE_ENV, "test");

    assert.equal(
        process.env.EMAIL_ALERTS_ENABLED,
        "false"
    );

    await connectDB();

    assert.equal(
        mongoose.connection.name,
        "authshield_test"
    );

    await User.init();

    await connectRedis();


    // Mock AI HTTP responses
    global.fetch = async (url, options) => {

        if (
            String(url) ===
            `${process.env.AI_ENGINE_URL}/predict`
        ) {

            if (riskLevel === "UNASSESSED") {
                throw new Error(
                    "Simulated AI engine outage"
                );
            }

            const scores = {
                LOW: 10,
                MEDIUM: 45,
                HIGH: 85
            };

            return new Response(
                JSON.stringify({

                    riskScore: scores[riskLevel],

                    riskLevel,

                    isAnomaly: riskLevel === "HIGH",

                    anomalyScore: 0,

                    recommendation:
                        riskLevel === "HIGH"
                            ? "BLOCK"
                            : riskLevel === "MEDIUM"
                                ? "REQUIRE_MFA"
                                : "ALLOW",

                    algorithm: "Isolation Forest"

                }),
                {
                    status: 200,
                    headers: {
                        "Content-Type": "application/json"
                    }
                }
            );

        }

        throw new Error(
            "Unexpected external HTTP request during test"
        );

    };

});


// ========================================
// CLEANUP
// ========================================

after(async () => {

    global.fetch = originalFetch;

    try {

        if (
            mongoose.connection.readyState === 1 &&
            mongoose.connection.name === "authshield_test"
        ) {

            const emails = [
                email,
                missingEmail,
                bruteEmail
            ];

            const emailHashes = emails.map(value =>
                crypto
                    .createHash("sha256")
                    .update(value)
                    .digest("hex")
            );

            await LoginEvent.deleteMany({
                emailHash: {
                    $in: emailHashes
                }
            });

            await User.deleteMany({
                email: {
                    $in: emails
                }
            });

            if (redisClient.isReady) {

                for (const hash of emailHashes) {

                    await redisClient.del(
                        `login:failed:${hash}`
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


// ========================================
// AUTHENTICATION SECURITY TESTS
// ========================================

describe("AuthShield AI Authentication Tests", {

    concurrency: false

}, () => {


    // AUTH-01
    test("Register a valid user", async () => {

        const response = await request(app)
            .post("/api/auth/register")
            .set("Origin", origin)
            .send(testUser);

        assert.equal(response.status, 201);

        assert.equal(
            response.body.message,
            "Registration request completed"
        );

    });


    // AUTH-02
    test("Reject invalid email address", async () => {

        const response = await request(app)
            .post("/api/auth/register")
            .set("Origin", origin)
            .send({
                ...testUser,
                email: "invalid-email"
            });

        assert.equal(response.status, 400);

    });


    // AUTH-03
    test("Reject weak password", async () => {

        const response = await request(app)
            .post("/api/auth/register")
            .set("Origin", origin)
            .send({
                ...testUser,
                password: "123456"
            });

        assert.equal(response.status, 400);

    });


    // AUTH-04
    test("Reject missing required fields", async () => {

        const response = await request(app)
            .post("/api/auth/register")
            .set("Origin", origin)
            .send({
                email
            });

        assert.equal(response.status, 400);

    });


    // AUTH-05
    test("Prevent duplicate user registration", async () => {

        const response = await request(app)
            .post("/api/auth/register")
            .set("Origin", origin)
            .send(testUser);

        assert.equal(response.status, 201);

        const count = await User.countDocuments({
            email
        });

        assert.equal(count, 1);

    });


    // AUTH-06
    test("Reject NoSQL injection input", async () => {

        const response = await request(app)
            .post("/api/auth/login")
            .set("Origin", origin)
            .send({
                email: {
                    $ne: null
                },
                password: {
                    $ne: null
                }
            });

        assert.equal(response.status, 400);

    });


    // AUTH-07
    test("Reject unauthorized role assignment", async () => {

        // Validate the strict registration schema
        // directly to avoid the five-request limiter.

        const { register } = require(
            "../controllers/authController"
        );

        let statusCode;
        let responseBody;

        const req = {
            body: {
                ...testUser,
                role: "admin"
            }
        };

        const res = {

            status(code) {
                statusCode = code;
                return this;
            },

            json(body) {
                responseBody = body;
                return this;
            }

        };

        await register(req, res);

        assert.equal(statusCode, 400);

        assert.equal(
            responseBody.message,
            "Invalid registration data"
        );

        const user = await User.findOne({
            email
        });

        assert.equal(user.role, "user");

    });


    // AUTH-08
    test("Store password using Argon2id hashing", async () => {

        const user = await User.findOne({
            email
        }).select("+password");

        assert.ok(user);

        assert.notEqual(
            user.password,
            password
        );

        assert.match(
            user.password,
            /^\$argon2id\$/
        );

        assert.equal(
            await argon2.verify(
                user.password,
                password
            ),
            true
        );

    });


    // AUTH-09
    test("Reject incorrect password", async () => {

        const response = await request(app)
            .post("/api/auth/login")
            .set("Origin", origin)
            .send({
                email,
                password: "IncorrectPassword!"
            });

        assert.equal(response.status, 401);

        assert.equal(
            response.body.message,
            "Invalid email or password"
        );

    });


    // AUTH-10
    test("Reject nonexistent user", async () => {

        const response = await request(app)
            .post("/api/auth/login")
            .set("Origin", origin)
            .send({
                email: missingEmail,
                password
            });

        assert.equal(response.status, 401);

        assert.equal(
            response.body.message,
            "Invalid email or password"
        );

    });


    // AUTH-11
    test("Block repeated failed login attempts", async () => {

        for (let i = 0; i < 5; i++) {

            const response = await request(app)
                .post("/api/auth/login")
                .set("Origin", origin)
                .send({
                    email: bruteEmail,
                    password: "WrongPassword!"
                });

            assert.equal(response.status, 401);

        }

        const blocked = await request(app)
            .post("/api/auth/login")
            .set("Origin", origin)
            .send({
                email: bruteEmail,
                password: "WrongPassword!"
            });

        assert.equal(blocked.status, 429);

        assert.equal(
            blocked.body.message,
            "Too many login attempts. Try again later."
        );

    });


    // AUTH-12
    test("Allow valid low-risk login", async () => {

        riskLevel = "LOW";

        const response = await agent
            .post("/api/auth/login")
            .set("Origin", origin)
            .send({
                email,
                password
            });

        assert.equal(response.status, 200);

        assert.equal(
            response.body.authenticated,
            true
        );

        assert.equal(
            response.body.authenticationMethod,
            "PASSWORD"
        );

        assert.equal(
            response.body.mfaRequired,
            false
        );

        assert.equal(
            response.body.user.password,
            undefined
        );

        const cookies =
            response.headers["set-cookie"] || [];

        sessionCookie = cookies.find(cookie =>
            cookie.startsWith("authshield.sid=")
        );

        assert.ok(sessionCookie);

    });


    // AUTH-13
    test("Session cookie uses secure attributes", () => {

        assert.ok(sessionCookie);

        assert.match(
            sessionCookie,
            /;\s*HttpOnly/i
        );

        assert.match(
            sessionCookie,
            /;\s*SameSite=Lax/i
        );

        assert.match(
            sessionCookie,
            /;\s*Path=\//i
        );

    });


    // AUTH-14
    test("Allow authenticated profile access", async () => {

        const response = await agent
            .get("/api/auth/me");

        assert.equal(response.status, 200);

        assert.equal(
            response.body.authenticated,
            true
        );

        const user = await User.findOne({
            email
        });

        assert.equal(
            response.body.userId,
            user._id.toString()
        );

        assert.equal(
            response.headers["cache-control"],
            "no-store"
        );

    });


    // AUTH-15
    test("Destroy session after successful logout", async () => {

        const response = await agent
            .post("/api/auth/logout")
            .set("Origin", origin);

        assert.equal(response.status, 200);

        assert.equal(
            response.body.message,
            "Logout successful"
        );

    });


    // AUTH-16
    test("Reject reused session cookie after logout", async () => {

        assert.ok(sessionCookie);

        const oldCookie =
            sessionCookie.split(";")[0];

        const response = await request(app)
            .get("/api/auth/me")
            .set("Cookie", oldCookie);

        assert.equal(response.status, 401);

    });


    // AUTH-17
    test("Block high-risk AI login", async () => {

        riskLevel = "HIGH";

        try {

            const response = await request(app)
                .post("/api/auth/login")
                .set("Origin", origin)
                .send({
                    email,
                    password
                });

            assert.equal(response.status, 403);

            assert.equal(
                response.body.authenticated,
                false
            );

            assert.ok(
                !(response.headers["set-cookie"] || [])
                    .some(cookie =>
                        cookie.startsWith("authshield.sid=")
                    )
            );

        } finally {

            riskLevel = "LOW";

        }

    });


    // AUTH-18
    test("Block login when AI engine is unavailable", async () => {

        riskLevel = "UNASSESSED";

        try {

            const response = await request(app)
    .post("/api/auth/login")
    .set("Origin", origin)
    .send({
        email,
        password
    });

            assert.equal(response.status, 503);

            assert.equal(
                response.body.authenticated,
                false
            );

        } finally {

            riskLevel = "LOW";

        }

    });


    // AUTH-19
    test("Block medium-risk login without MFA", async () => {

        riskLevel = "MEDIUM";

        try {

            const response = await request(app)
                .post("/api/auth/login")
                .set("Origin", origin)
                .send({
                    email,
                    password
                });

            assert.equal(response.status, 403);

            assert.equal(
                response.body.authenticated,
                false
            );

        } finally {

            riskLevel = "LOW";

        }

    });


    // AUTH-20
    test("Reject logout from untrusted origin", async () => {

        const response = await request(app)
            .post("/api/auth/logout")
            .set(
                "Origin",
                "https://untrusted.example"
            );

        assert.equal(response.status, 403);

    });


    // AUTH-21
    test("Reject simultaneous OTP and recovery code", async () => {

        const response = await request(app)
            .post("/api/auth/login")
            .set("Origin", origin)
            .send({
                email,
                password,
                token: "123456",
                recoveryCode: "AAAA-BBBB-CCCC-DDDD"
            });

        assert.equal(response.status, 400);

    });


    // AUTH-22
    test("Reject OTP for account without MFA", async () => {

        riskLevel = "LOW";

        const response = await request(app)
            .post("/api/auth/login")
            .set("Origin", origin)
            .send({
                email,
                password,
                token: "123456"
            });

        assert.equal(response.status, 400);

    });

    // AUTH-23
test("Store successful login event in MongoDB", async () => {

    const emailHash = crypto
        .createHash("sha256")
        .update(email)
        .digest("hex");

    const event = await LoginEvent.findOne({
        emailHash,
        status: "SUCCESS"
    });

    assert.ok(event, "Successful login event not stored");

    assert.equal(event.riskLevel, "LOW");
    assert.equal(event.riskScore, 10);
    assert.ok(event.userId);

});


// AUTH-24
test("Store failed login event in MongoDB", async () => {

    const emailHash = crypto
        .createHash("sha256")
        .update(email)
        .digest("hex");

    const event = await LoginEvent.findOne({
        emailHash,
        status: "FAILED"
    });

    assert.ok(event, "Failed login event not stored");

    assert.ok(event.failedAttempts >= 1);

});


// AUTH-25
test("Store blocked high-risk login event in MongoDB", async () => {

    const emailHash = crypto
        .createHash("sha256")
        .update(email)
        .digest("hex");

    const event = await LoginEvent.findOne({
        emailHash,
        status: "BLOCKED",
        riskLevel: "HIGH"
    });

    assert.ok(event, "Blocked login event not stored");

    assert.equal(event.riskScore, 85);
    assert.equal(event.recommendation, "BLOCK");

});


});
