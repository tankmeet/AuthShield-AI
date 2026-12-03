
// Load isolated test environment
require("./setup");

const {
    describe,
    test,
    before,
    after
} = require("node:test");

const assert = require("node:assert/strict");

const request = require("supertest");
const mongoose = require("mongoose");

const connectDB = require("../config/db");

const {
    redisClient,
    connectRedis
} = require("../config/redis");

const app = require("../app");


// Connect test databases
before(async () => {

    await connectDB();

    if (mongoose.connection.name !== "authshield_test") {
        throw new Error("Unsafe database connection");
    }

    await connectRedis();

});


// Close database connections
after(async () => {

    try {

        if (redisClient.isOpen) {
            await redisClient.quit();
        }

    } finally {

        await mongoose.disconnect();

    }

});


describe("AuthShield AI Security Tests", () => {


    test("Backend root endpoint is available", async () => {

        const response = await request(app).get("/");

        assert.equal(response.status, 200);

        assert.equal(
            response.body.project,
            "AuthShield AI"
        );

    });


    test("Backend health check is successful", async () => {

        const response = await request(app)
            .get("/api/health");

        assert.equal(response.status, 200);

        assert.equal(
            response.body.mongodb,
            "Connected"
        );

        assert.equal(
            response.body.redis,
            "Connected"
        );

    });


    test("Reject unauthenticated user profile request", async () => {

        const response = await request(app)
            .get("/api/auth/me");

        assert.equal(response.status, 401);

    });


    test("Reject unauthenticated security events request", async () => {

        const response = await request(app)
            .get("/api/security/events");

        assert.equal(response.status, 401);

    });


    test("Reject unauthenticated AI health request", async () => {

        const response = await request(app)
            .get("/api/security/health");

        assert.equal(response.status, 401);

    });


    test("Reject unauthenticated trusted devices request", async () => {

        const response = await request(app)
            .get("/api/devices");

        assert.equal(response.status, 401);

    });


    test("X-Content-Type-Options header is enabled", async () => {

        const response = await request(app).get("/");

        assert.equal(
            response.headers["x-content-type-options"],
            "nosniff"
        );

    });


    test("Content Security Policy header is enabled", async () => {

        const response = await request(app).get("/");

        assert.ok(
            response.headers["content-security-policy"]
        );

    });


    test("Clickjacking protection header is enabled", async () => {

        const response = await request(app).get("/");

        assert.match(
            response.headers["x-frame-options"] || "",
            /^(DENY|SAMEORIGIN)$/
        );

    });


    test("Express technology disclosure is disabled", async () => {

        const response = await request(app).get("/");

        assert.equal(
            response.headers["x-powered-by"],
            undefined
        );

    });


    test("Trusted frontend CORS origin is allowed", async () => {

        const response = await request(app)
            .get("/")
            .set("Origin", "http://localhost:3000");

        assert.equal(
            response.headers["access-control-allow-origin"],
            "http://localhost:3000"
        );

        assert.equal(
            response.headers["access-control-allow-credentials"],
            "true"
        );

    });


    test("Untrusted CORS origin is not authorized", async () => {

        const response = await request(app)
            .get("/")
            .set("Origin", "https://untrusted.example");

        assert.notEqual(
            response.headers["access-control-allow-origin"],
            "https://untrusted.example"
        );

        assert.notEqual(
            response.headers["access-control-allow-origin"],
            "*"
        );

    });


});
