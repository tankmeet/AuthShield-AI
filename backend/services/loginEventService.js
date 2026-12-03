
const { detectImpossibleTravel } = require("./travelService");
const { getLocation } = require("./geoService");
const LoginEvent = require("../models/LoginEvent");
const { assessRisk } = require("./aiService");
const { checkDevice } = require("./deviceService");
const { redisClient } = require("../config/redis");

const crypto = require("node:crypto");

const logger = require("../config/logger");
const { logSecurityEvent } = require("./securityLogger");


function defaultRisk() {

    return {

        riskScore: null,
        riskLevel: "UNASSESSED",
        isAnomaly: null,
        anomalyScore: null,
        recommendation: "REVIEW_REQUIRED",
        algorithm: "Isolation Forest"

    };

}


// Assess risk before authentication

async function evaluateLoginRisk({

    req,
    userId = null,
    emailHash,
    failedAttempts = 0

}) {

    const ipAddress = req.ip || "Unknown";

    const location = getLocation(ipAddress);

    const previousLogin = userId && location.available

        ? await LoginEvent.findOne({

            userId,
            status: "SUCCESS",
            "location.available": true,
            "location.latitude": { $type: "number" },
            "location.longitude": { $type: "number" }

        })

        .sort({ createdAt: -1 })
        .select("location createdAt")
        .lean()

        : null;


    const travel = detectImpossibleTravel(

        previousLogin?.location,
        location,
        previousLogin?.createdAt,
        new Date()

    );


    const userAgent = (

        req.get("user-agent") || "Unknown"

    ).slice(0, 512);


    const loginHour = new Date().getUTCHours();


    const [knownIP, deviceStatus] = await Promise.all([

        LoginEvent.exists({

            emailHash,
            status: "SUCCESS",
            ipAddress

        }),

        checkDevice(req, userId)

    ]);


    const ipHash = crypto

        .createHash("sha256")
        .update(ipAddress)
        .digest("hex");


    const minute = Math.floor(Date.now() / 60000);

    const requestKey =
        `login:frequency:${ipHash}:${minute}`;


    const requestsPerMinute = Number(

        await redisClient.eval(

            `local count = redis.call("INCR", KEYS[1])
             if count == 1 then
                 redis.call("EXPIRE", KEYS[1], 120)
             end
             return count`,

            {

                keys: [requestKey],
                arguments: []

            }

        )

    );


    const features = {

        failedAttempts,

        loginHour,

        isNewDevice: deviceStatus.isNewDevice,

        isNewIP: knownIP ? 0 : 1,

        requestsPerMinute,

        isUnusualLocation:
            travel.impossibleTravel ? 1 : 0

    };


    logger.info("Device and travel assessment completed", {

        event: "LOGIN_CONTEXT_ASSESSED",

        category: "SECURITY",

        requestId: req.requestId || null,

        travelAssessed: travel.assessed === true,

        impossibleTravel:
            travel.impossibleTravel === true,

        locationAvailable:
            location.available === true,

        knownDevice:
            deviceStatus.isNewDevice === 0,

        trustedDevice:
            deviceStatus.trusted === true

    });


    let risk = defaultRisk();


    try {

        const prediction = await assessRisk(features);

        if (

            prediction &&

            Number.isFinite(prediction.riskScore) &&

            prediction.riskScore >= 0 &&

            prediction.riskScore <= 100 &&

            typeof prediction.isAnomaly === "boolean"

        ) {

            const score = prediction.riskScore;

            const riskLevel =

                score >= 60 ? "HIGH" :

                score >= 30 ? "MEDIUM" :

                "LOW";


            risk = {

                ...prediction,

                riskLevel,

                recommendation:

                    riskLevel === "HIGH" ? "BLOCK" :

                    riskLevel === "MEDIUM"
                        ? "REQUIRE_MFA"

                        : "ALLOW"

            };

        }

    } catch {

        logger.error("Risk evaluation failed", {

            event: "AI_RISK_EVALUATION_FAILED",

            category: "SECURITY",

            requestId: req.requestId || null

        });

    }


    logger.log(

        risk.riskLevel === "UNASSESSED" ? "error" :

        risk.riskLevel === "HIGH" ? "warn" :

        "info",

        "AI risk assessment completed",

        {

            event: "AI_RISK_ASSESSED",

            category: "SECURITY",

            requestId: req.requestId || null,

            riskScore: risk.riskScore,

            riskLevel: risk.riskLevel,

            isAnomaly: risk.isAnomaly,

            recommendation: risk.recommendation,

            algorithm: risk.algorithm

        }

    );


    if (risk.riskLevel === "HIGH") {

        logSecurityEvent("HIGH_RISK_LOGIN", {

            requestId: req.requestId,

            userId,

            riskLevel: risk.riskLevel,

            riskScore: risk.riskScore,

            failedAttempts

        });

    }


    if (travel.impossibleTravel) {

        logSecurityEvent("IMPOSSIBLE_TRAVEL", {

            requestId: req.requestId,

            userId,

            riskLevel: risk.riskLevel,

            riskScore: risk.riskScore,

            failedAttempts

        });

    }


    return {

        ipAddress,

        userAgent,

        location,

        travel,

        features,

        risk

    };

}


// Save authentication events

async function logLoginEvent({

    req,

    userId = null,

    emailHash,

    status,

    failedAttempts = 0,

    assessment = null,

    authenticationMethod = null

}) {

    try {

        const evaluated = assessment ||

            await evaluateLoginRisk({

                req,

                userId,

                emailHash,

                failedAttempts

            });


        const {

            ipAddress,

            userAgent,

            location,

            travel,

            features,

            risk

        } = evaluated;


        await LoginEvent.create({

            userId,

            emailHash,

            ipAddress,

            userAgent,

            location,

            distanceKm: travel.distanceKm,

            travelSpeedKmh: travel.travelSpeedKmh,

            impossibleTravel: travel.impossibleTravel,

            travelAssessed: travel.assessed,

            status,

            ...features,

            failedAttempts,

            riskScore: risk.riskScore,

            riskLevel: risk.riskLevel,

            isAnomaly: risk.isAnomaly,

            anomalyScore: risk.anomalyScore ?? null,

            recommendation: risk.recommendation,

            algorithm: risk.algorithm

        });


        const eventMap = {

            SUCCESS: "LOGIN_SUCCESS",

            FAILED: "LOGIN_FAILED",

            BLOCKED: "LOGIN_BLOCKED"

        };


        if (Object.hasOwn(eventMap, status)) {

            logSecurityEvent(eventMap[status], {

                requestId: req.requestId,

                userId,

                riskLevel: risk.riskLevel,

                riskScore: risk.riskScore,

                authenticationMethod,

                failedAttempts

            });

        }


        return risk;

    } catch {

        logger.error("Login event persistence failed", {

            event: "LOGIN_EVENT_PERSISTENCE_FAILED",

            category: "SECURITY",

            requestId: req.requestId || null

        });

        return null;

    }

}


module.exports = logLoginEvent;

module.exports.evaluateLoginRisk = evaluateLoginRisk;
