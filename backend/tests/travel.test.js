require("./setup");

process.env.EMAIL_ALERTS_ENABLED = "false";

const { describe, test, before, after } = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("crypto");
const mongoose = require("mongoose");
const geoip = require("geoip-lite");

const connectDB = require("../config/db");

const {
    redisClient,
    connectRedis
} = require("../config/redis");

const LoginEvent = require("../models/LoginEvent");

const {
    normalizeIP,
    getLocation
} = require("../services/geoService");

const {
    calculateDistance,
    detectImpossibleTravel
} = require("../services/travelService");

const logLoginEvent = require("../services/loginEventService");

const {
    evaluateLoginRisk
} = require("../services/loginEventService");

const originalLookup = geoip.lookup;
const originalFetch = global.fetch;

const userId = new mongoose.Types.ObjectId();

const emailHash = crypto
    .createHash("sha256")
    .update(crypto.randomUUID())
    .digest("hex");

const AHMEDABAD = {
    country: "IN",
    region: "GJ",
    city: "Ahmedabad",
    latitude: 23.0225,
    longitude: 72.5714,
    timezone: "Asia/Kolkata",
    available: true
};

const LONDON = {
    country: "GB",
    region: "ENG",
    city: "London",
    latitude: 51.5074,
    longitude: -0.1278,
    timezone: "Europe/London",
    available: true
};

const UNKNOWN = {
    country: null,
    region: null,
    city: null,
    latitude: null,
    longitude: null,
    timezone: null,
    available: false
};

const UNKNOWN_TRAVEL = {
    distanceKm: null,
    travelSpeedKmh: null,
    impossibleTravel: false,
    assessed: false
};

const start = new Date("2026-01-01T10:00:00Z");

const oneHourLater = new Date(
    start.getTime() + 3600000
);

const twelveHoursLater = new Date(
    start.getTime() + 12 * 3600000
);

let capturedFeatures;
let assessment;


// Create a simulated request
function createRequest(ip = "198.51.100.20") {

    return {
        ip,
        cookies: {},
        get: () => "AuthShield Travel Test Browser"
    };

}


// Prepare test environment
before(async () => {

    assert.equal(process.env.NODE_ENV, "test");

    await connectDB();

    assert.equal(
        mongoose.connection.name,
        "authshield_test"
    );

    await LoginEvent.init();
    await connectRedis();

    // Controlled geolocation responses
    geoip.lookup = (ip) => {

        if (ip === "192.0.2.10") {

            return {
                country: "IN",
                region: "GJ",
                city: "Ahmedabad",
                ll: [23.0225, 72.5714],
                timezone: "Asia/Kolkata"
            };

        }

        if (ip === "198.51.100.20") {

            return {
                country: "GB",
                region: "ENG",
                city: "London",
                ll: [51.5074, -0.1278],
                timezone: "Europe/London"
            };

        }

        if (ip === "2001:db8::1") {

            return {
                country: "GB",
                ll: [51.5074, -0.1278]
            };

        }

        if (ip === "203.0.113.99") {

            throw new Error("Simulated GeoIP failure");

        }

        return null;

    };

    // Controlled AI risk prediction
    global.fetch = async (url, options) => {

        if (
            String(url) !==
            `${process.env.AI_ENGINE_URL}/predict`
        ) {
            throw new Error("Unexpected HTTP request");
        }

        capturedFeatures = JSON.parse(options.body);

        const unusual =
            capturedFeatures.isUnusualLocation === 1;

        return new Response(JSON.stringify({
            riskScore: unusual ? 85 : 10,
            riskLevel: unusual ? "HIGH" : "LOW",
            isAnomaly: unusual,
            anomalyScore: unusual ? -0.2 : 0.2,
            recommendation: unusual ? "BLOCK" : "ALLOW",
            algorithm: "Isolation Forest"
        }), {
            status: 200,
            headers: {
                "Content-Type": "application/json"
            }
        });

    };

});


// Clean up isolated test data
after(async () => {

    geoip.lookup = originalLookup;
    global.fetch = originalFetch;

    try {

        if (
            mongoose.connection.readyState === 1 &&
            mongoose.connection.name === "authshield_test"
        ) {

            await LoginEvent.deleteMany({
                emailHash
            });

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


describe("AuthShield AI Geolocation Tests", {
    concurrency: false
}, () => {


    test("GEO-01: Normalize IPv4 address", () => {

        assert.equal(
            normalizeIP("192.0.2.10"),
            "192.0.2.10"
        );

    });


    test("GEO-02: Normalize IPv6 address", () => {

        assert.equal(
            normalizeIP("2001:db8::1"),
            "2001:db8::1"
        );

    });


    test("GEO-03: Normalize IPv4-mapped IPv6", () => {

        assert.equal(
            normalizeIP("::ffff:192.0.2.10"),
            "192.0.2.10"
        );

        assert.equal(
            normalizeIP("::FFFF:192.0.2.10"),
            "192.0.2.10"
        );

    });


    test("GEO-04: Reject non-string IP values", () => {

        assert.equal(normalizeIP(null), null);
        assert.equal(normalizeIP(undefined), null);
        assert.equal(normalizeIP(12345), null);
        assert.equal(normalizeIP({}), null);

    });


    test("GEO-05: Remove whitespace from IP", () => {

        assert.equal(
            normalizeIP(" 192.0.2.10 "),
            "192.0.2.10"
        );

    });


    test("GEO-06: Reject invalid IP addresses", () => {

        assert.deepEqual(
            getLocation("invalid-ip"),
            UNKNOWN
        );

        assert.deepEqual(
            getLocation("999.999.999.999"),
            UNKNOWN
        );

        assert.deepEqual(
            getLocation(null),
            UNKNOWN
        );

    });


    test("GEO-07: Handle localhost and private IP", () => {

        for (const ip of [
            "127.0.0.1",
            "::1",
            "192.168.1.1",
            "10.0.0.1"
        ]) {

            assert.deepEqual(
                getLocation(ip),
                UNKNOWN
            );

        }

    });


    test("GEO-08: Return complete geolocation data", () => {

        assert.deepEqual(
            getLocation("192.0.2.10"),
            AHMEDABAD
        );

        assert.deepEqual(
            getLocation("198.51.100.20"),
            LONDON
        );

    });


    test("GEO-09: Handle incomplete IPv6 location", () => {

        const result = getLocation("2001:db8::1");

        assert.equal(result.available, true);
        assert.equal(result.country, "GB");
        assert.equal(result.city, null);
        assert.equal(result.region, null);
        assert.equal(result.timezone, null);
        assert.equal(result.latitude, 51.5074);

    });


    test("GEO-10: Handle unavailable location", () => {

        assert.deepEqual(
            getLocation("203.0.113.10"),
            UNKNOWN
        );

    });


    test("GEO-11: Handle GeoIP lookup failure", () => {

        assert.deepEqual(
            getLocation("203.0.113.99"),
            UNKNOWN
        );

    });

});


describe("AuthShield AI Impossible Travel Tests", {
    concurrency: false
}, () => {


    test("TRV-01: Calculate geographical distance", () => {

        const distance = calculateDistance(
            AHMEDABAD.latitude,
            AHMEDABAD.longitude,
            LONDON.latitude,
            LONDON.longitude
        );

        assert.ok(distance > 6500);
        assert.ok(distance < 7500);

    });


    test("TRV-02: Verify same-location distance", () => {

        const distance = calculateDistance(
            23.0225,
            72.5714,
            23.0225,
            72.5714
        );

        assert.equal(distance, 0);

    });


    test("TRV-03: Verify distance symmetry", () => {

        const forward = calculateDistance(
            23.0225, 72.5714,
            51.5074, -0.1278
        );

        const backward = calculateDistance(
            51.5074, -0.1278,
            23.0225, 72.5714
        );

        assert.ok(
            Math.abs(forward - backward) < 0.001
        );

    });


    test("TRV-04: Handle opposite points on Earth", () => {

        const distance = calculateDistance(
            0, 0, 0, 180
        );

        assert.ok(Number.isFinite(distance));
        assert.ok(distance > 20000);
        assert.ok(distance < 20100);

    });


    test("TRV-05: Detect impossible travel", () => {

        const result = detectImpossibleTravel(
            AHMEDABAD,
            LONDON,
            start,
            oneHourLater
        );

        assert.equal(result.assessed, true);
        assert.equal(result.impossibleTravel, true);
        assert.ok(result.distanceKm > 6500);
        assert.ok(result.travelSpeedKmh > 900);

    });


    test("TRV-06: Allow physically plausible travel", () => {

        const result = detectImpossibleTravel(
            AHMEDABAD,
            LONDON,
            start,
            twelveHoursLater
        );

        assert.equal(result.assessed, true);
        assert.equal(result.impossibleTravel, false);
        assert.ok(result.travelSpeedKmh < 900);

    });


    test("TRV-07: Verify travel speed calculation", () => {

        const result = detectImpossibleTravel(
            AHMEDABAD,
            LONDON,
            start,
            oneHourLater
        );

        assert.equal(
            result.distanceKm,
            result.travelSpeedKmh
        );

    });


    test("TRV-08: Allow same-location login", () => {

        const result = detectImpossibleTravel(
            AHMEDABAD,
            AHMEDABAD,
            start,
            oneHourLater
        );

        assert.equal(result.assessed, true);
        assert.equal(result.distanceKm, 0);
        assert.equal(result.travelSpeedKmh, 0);
        assert.equal(result.impossibleTravel, false);

    });


    test("TRV-09: Apply minimum distance threshold", () => {

        const nearby = {
            available: true,
            latitude: 23.1,
            longitude: 72.6
        };

        const result = detectImpossibleTravel(
            AHMEDABAD,
            nearby,
            start,
            new Date(start.getTime() + 1000)
        );

        assert.equal(result.assessed, true);
        assert.ok(result.distanceKm < 500);
        assert.ok(result.travelSpeedKmh > 900);
        assert.equal(result.impossibleTravel, false);

    });


    test("TRV-10: Handle missing previous login", () => {

        assert.deepEqual(
            detectImpossibleTravel(
                null,
                LONDON,
                null,
                oneHourLater
            ),
            UNKNOWN_TRAVEL
        );

    });


    test("TRV-11: Handle unavailable current location", () => {

        assert.deepEqual(
            detectImpossibleTravel(
                AHMEDABAD,
                UNKNOWN,
                start,
                oneHourLater
            ),
            UNKNOWN_TRAVEL
        );

    });


    test("TRV-12: Reject invalid coordinates", () => {

        const locations = [

            {
                available: true,
                latitude: 100,
                longitude: 72
            },

            {
                available: true,
                latitude: 23,
                longitude: 200
            },

            {
                available: true,
                latitude: NaN,
                longitude: 72
            },

            {
                available: true,
                latitude: null,
                longitude: 72
            },

            {
                available: true,
                latitude: 23,
                longitude: Infinity
            }

        ];

        for (const location of locations) {

            assert.deepEqual(
                detectImpossibleTravel(
                    AHMEDABAD,
                    location,
                    start,
                    oneHourLater
                ),
                UNKNOWN_TRAVEL
            );

        }

    });


    test("TRV-13: Reject invalid timestamps", () => {

        assert.deepEqual(
            detectImpossibleTravel(
                AHMEDABAD,
                LONDON,
                "invalid-date",
                oneHourLater
            ),
            UNKNOWN_TRAVEL
        );

    });


    test("TRV-14: Reject identical timestamps", () => {

        assert.deepEqual(
            detectImpossibleTravel(
                AHMEDABAD,
                LONDON,
                start,
                start
            ),
            UNKNOWN_TRAVEL
        );

    });


    test("TRV-15: Reject negative travel duration", () => {

        assert.deepEqual(
            detectImpossibleTravel(
                AHMEDABAD,
                LONDON,
                oneHourLater,
                start
            ),
            UNKNOWN_TRAVEL
        );

    });


    test("TRV-16: Reject missing timestamps", () => {

        assert.deepEqual(
            detectImpossibleTravel(
                AHMEDABAD,
                LONDON,
                null,
                oneHourLater
            ),
            UNKNOWN_TRAVEL
        );

        assert.deepEqual(
            detectImpossibleTravel(
                AHMEDABAD,
                LONDON,
                start,
                null
            ),
            UNKNOWN_TRAVEL
        );

    });


    test("TRV-17: Support default current timestamp", () => {

        const result = detectImpossibleTravel(
            AHMEDABAD,
            LONDON,
            new Date(Date.now() - 3600000)
        );

        assert.equal(result.assessed, true);
        assert.equal(result.impossibleTravel, true);

    });

});


describe("AuthShield AI Travel Integration Tests", {
    concurrency: false
}, () => {


    test("INT-01: Handle first login without history", async () => {

        const result = await evaluateLoginRisk({
            req: createRequest(),
            userId,
            emailHash
        });

        assert.equal(result.travel.assessed, false);
        assert.equal(result.features.isUnusualLocation, 0);
        assert.equal(result.risk.riskLevel, "LOW");

    });


    test("INT-02: Create successful historical login", async () => {

        const previous = await LoginEvent.create({
            userId,
            emailHash,
            ipAddress: "192.0.2.10",
            location: AHMEDABAD,
            status: "SUCCESS",
            loginHour: 10,
            riskLevel: "LOW",
            riskScore: 10,
            createdAt: new Date(
                Date.now() - 3600000
            )
        });

        assert.ok(previous._id);
        assert.equal(previous.location.city, "Ahmedabad");

    });


    test("INT-03: Ignore newer failed login history", async () => {

        await LoginEvent.create({
            userId,
            emailHash,
            ipAddress: "198.51.100.20",
            location: LONDON,
            status: "FAILED",
            loginHour: 11,
            createdAt: new Date(
                Date.now() - 60000
            )
        });

        assessment = await evaluateLoginRisk({
            req: createRequest(),
            userId,
            emailHash
        });

        assert.equal(
            assessment.travel.assessed,
            true
        );

        assert.equal(
            assessment.travel.impossibleTravel,
            true
        );

        assert.ok(
            assessment.travel.distanceKm > 6500
        );

    });


    test("INT-04: Send unusual location feature to AI", () => {

        assert.equal(
            assessment.features.isUnusualLocation,
            1
        );

        assert.equal(
            capturedFeatures.isUnusualLocation,
            1
        );

        assert.equal(
            assessment.risk.riskLevel,
            "HIGH"
        );

        assert.equal(
            assessment.risk.recommendation,
            "BLOCK"
        );

    });


    test("INT-05: Persist impossible travel event", async () => {

        const risk = await logLoginEvent({
            req: createRequest(),
            userId,
            emailHash,
            status: "BLOCKED",
            assessment
        });

        assert.ok(risk);
        assert.equal(risk.riskLevel, "HIGH");

        const event = await LoginEvent.findOne({
            emailHash,
            status: "BLOCKED"
        });

        assert.ok(event);

        assert.equal(event.impossibleTravel, true);
        assert.equal(event.travelAssessed, true);
        assert.equal(event.isUnusualLocation, 1);
        assert.equal(event.location.country, "GB");
        assert.equal(event.location.city, "London");
        assert.equal(event.riskScore, 85);
        assert.equal(event.recommendation, "BLOCK");

        assert.ok(event.distanceKm > 6500);
        assert.ok(event.travelSpeedKmh > 900);

    });


    test("INT-06: Ignore blocked login history", async () => {

        const result = await evaluateLoginRisk({
            req: createRequest(),
            userId,
            emailHash
        });

        assert.equal(
            result.travel.impossibleTravel,
            true
        );

    });


    test("INT-07: Recognize normal login location", async () => {

        const result = await evaluateLoginRisk({
            req: createRequest("192.0.2.10"),
            userId,
            emailHash
        });

        assert.equal(result.travel.assessed, true);
        assert.equal(result.travel.distanceKm, 0);
        assert.equal(result.travel.impossibleTravel, false);
        assert.equal(result.features.isUnusualLocation, 0);
        assert.equal(result.features.isNewIP, 0);
        assert.equal(result.risk.riskLevel, "LOW");

    });


    test("INT-08: Handle unavailable current geolocation", async () => {

        const result = await evaluateLoginRisk({
            req: createRequest("127.0.0.1"),
            userId,
            emailHash
        });

        assert.equal(result.location.available, false);
        assert.equal(result.travel.assessed, false);
        assert.equal(result.features.isUnusualLocation, 0);

    });


    test("INT-09: Ignore history belonging to another user", async () => {

        const result = await evaluateLoginRisk({
            req: createRequest(),
            userId: new mongoose.Types.ObjectId(),
            emailHash
        });

        assert.equal(result.travel.assessed, false);
        assert.equal(result.travel.impossibleTravel, false);

    });


    test("INT-10: Ignore history without valid location", async () => {

        await LoginEvent.create({
            userId,
            emailHash,
            ipAddress: "127.0.0.1",
            location: UNKNOWN,
            status: "SUCCESS",
            loginHour: 11,
            createdAt: new Date(
                Date.now() - 1000
            )
        });

        const result = await evaluateLoginRisk({
            req: createRequest(),
            userId,
            emailHash
        });

        assert.equal(result.travel.assessed, true);
        assert.equal(result.travel.impossibleTravel, true);

    });

});