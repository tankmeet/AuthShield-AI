const crypto = require("crypto");

const { redisClient } = require("../config/redis");

const {
    sendVerificationCode
} = require("./emailService");

const OTP_EXPIRY = 300;
const RESEND_COOLDOWN = 60;
const MAX_ATTEMPTS = 5;


// ========================================
// GENERATE SECURE OTP
// ========================================

function generateOTP() {

    return crypto
        .randomInt(0, 1000000)
        .toString()
        .padStart(6, "0");

}


// ========================================
// HASH REGISTRATION OTP
// ========================================

function hashOTP(userId, sessionId, otp) {

    const secret = process.env.OTP_HMAC_SECRET;

    if (
        !secret ||
        !/^[a-fA-F0-9]{64}$/.test(secret)
    ) {

        throw new Error("Invalid OTP_HMAC_SECRET");

    }

    return crypto
        .createHmac(
            "sha256",
            Buffer.from(secret, "hex")
        )
        .update(JSON.stringify([
            "REGISTRATION",
            String(userId),
            sessionId,
            otp
        ]))
        .digest("hex");

}


// ========================================
// REDIS KEY GENERATION
// ========================================

function getKeys(userId) {

    return {

        otpKey: `registration:otp:${userId}`,

        cooldownKey:
            `registration:cooldown:${userId}`,

        attemptsKey:
            `registration:attempts:${userId}`

    };

}


// ========================================
// CREATE REGISTRATION VERIFICATION
// ========================================

async function createRegistrationVerification({
    userId,
    email,
    sessionId
}) {

    if (!userId || !email || !sessionId) {

        return {
            success: false,
            reason: "INVALID_REQUEST"
        };

    }

    const {
        otpKey,
        cooldownKey,
        attemptsKey
    } = getKeys(userId);

    const otp = generateOTP();

    const hashedOTP = hashOTP(
        userId,
        sessionId,
        otp
    );

    const created = await redisClient.eval(

        `
        local attempts = tonumber(
            redis.call('GET', KEYS[3]) or '0'
        )

        if attempts >= tonumber(ARGV[4]) then
            return -1
        end

        if redis.call('EXISTS', KEYS[2]) == 1 then
            return 0
        end

        redis.call(
            'SET', KEYS[1], ARGV[1],
            'EX', ARGV[2]
        )

        redis.call(
            'SET', KEYS[2], '1',
            'EX', ARGV[3]
        )

        return 1
        `,

        {
            keys: [
                otpKey,
                cooldownKey,
                attemptsKey
            ],

            arguments: [
                hashedOTP,
                String(OTP_EXPIRY),
                String(RESEND_COOLDOWN),
                String(MAX_ATTEMPTS)
            ]
        }

    );

    if (Number(created) !== 1) {

        return {

            success: false,

            reason: Number(created) === -1
                ? "TOO_MANY_ATTEMPTS"
                : "COOLDOWN_ACTIVE"

        };

    }

    const sent = await sendVerificationCode({

        to: email,

        code: otp

    });

    if (!sent) {

        await redisClient.eval(

            `
            if redis.call('GET', KEYS[1]) == ARGV[1] then
                redis.call('DEL', KEYS[1])
            end
            return 1
            `,

            {
                keys: [otpKey],
                arguments: [hashedOTP]
            }

        );

        return {

            success: false,

            reason: "EMAIL_DELIVERY_FAILED"

        };

    }

    return {

        success: true,

        expiresIn: OTP_EXPIRY,

        resendAfter: RESEND_COOLDOWN

    };

}


// ========================================
// VERIFY REGISTRATION OTP
// ========================================

async function verifyRegistrationCode({
    userId,
    sessionId,
    otp
}) {

    if (
        !userId ||
        !sessionId ||
        typeof otp !== "string" ||
        !/^\d{6}$/.test(otp)
    ) {

        return {

            success: false,

            reason: "INVALID_CODE"

        };

    }

    const {
        otpKey,
        attemptsKey
    } = getKeys(userId);

    const candidateHash = hashOTP(
        userId,
        sessionId,
        otp
    );

    const result = await redisClient.eval(

        `
        local attempts = tonumber(
            redis.call('GET', KEYS[2]) or '0'
        )

        if attempts >= tonumber(ARGV[2]) then
            return -2
        end

        local stored = redis.call(
            'GET', KEYS[1]
        )

        if not stored then
            return -1
        end

        if stored ~= ARGV[1] then

            local n = redis.call(
                'INCR', KEYS[2]
            )

            if n == 1 then
                redis.call(
                    'EXPIRE', KEYS[2], 900
                )
            end

            if n >= tonumber(ARGV[2]) then

                redis.call('DEL', KEYS[1])

                return -2

            end

            return 0

        end

        redis.call('DEL', KEYS[1])
        redis.call('DEL', KEYS[2])

        return 1
        `,

        {
            keys: [
                otpKey,
                attemptsKey
            ],

            arguments: [
                candidateHash,
                String(MAX_ATTEMPTS)
            ]
        }

    );

    switch (Number(result)) {

        case 1:

            return {
                success: true
            };

        case -1:

            return {
                success: false,
                reason: "CODE_EXPIRED"
            };

        case -2:

            return {
                success: false,
                reason: "TOO_MANY_ATTEMPTS"
            };

        default:

            return {
                success: false,
                reason: "INVALID_CODE"
            };

    }

}


// ========================================
// EXPORT FUNCTIONS
// ========================================

module.exports = {

    createRegistrationVerification,

    verifyRegistrationCode

};