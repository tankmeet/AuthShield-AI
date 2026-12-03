

const {
    generateRecoveryCodes,
    hashRecoveryCodes
} = require("../services/recoveryService");
const User = require("../models/User");
const argon2 = require("argon2");
const { z } = require("zod");
const { redisClient } = require("../config/redis");

const {
    generateMFA,
    verifyMFA
} = require("../services/mfaService");

const setupSchema = z.object({
    password: z.string().min(1).max(128)
}).strict();

const verifySchema = z.object({
    token: z.string().regex(/^\d{6}$/)
}).strict();

// Limit MFA requests
async function rateLimit(userId, action) {
    const key = `mfa:${action}:${userId}`;

    const attempts = await redisClient.eval(
        `local n = redis.call('INCR', KEYS[1])
         if n == 1 then
             redis.call('EXPIRE', KEYS[1], 300)
         end
         return n`,
        {
            keys: [key],
            arguments: []
        }
    );

    return Number(attempts) > 5;
}

// Generate MFA QR code
exports.setupMFA = async (req, res) => {
    try {
        res.set("Cache-Control", "no-store");

        const userId = req.session?.userId;

        if (!userId) {
            return res.status(401).json({
                message: "Unauthorized"
            });
        }

        const result = setupSchema.safeParse(req.body);

        if (!result.success) {
            return res.status(400).json({
                message: "Password is required"
            });
        }

        if (await rateLimit(userId, "setup")) {
            return res.status(429).json({
                message: "Too many requests"
            });
        }

        const user = await User.findById(userId)
            .select("+password");

        if (!user) {
            return res.status(401).json({
                message: "Unauthorized"
            });
        }

        if (user.mfaEnabled) {
            return res.status(409).json({
                message: "MFA is already enabled"
            });
        }

        const validPassword = await argon2.verify(
            user.password,
            result.data.password
        );

        if (!validPassword) {
            return res.status(401).json({
                message: "Invalid credentials"
            });
        }

        const { encryptedSecret, qrCode } =
            await generateMFA(user.email);

        const updated = await User.updateOne(
            {
                _id: userId,
                mfaEnabled: { $ne: true }
            },
            {
                $set: {
                    mfaPendingSecret: encryptedSecret,
                    mfaPendingExpiresAt: new Date(
                        Date.now() + 10 * 60 * 1000
                    )
                }
            }
        );

        if (!updated.matchedCount) {
            return res.status(409).json({
                message: "MFA setup unavailable"
            });
        }

        return res.status(200).json({
            message: "Scan QR code with authenticator",
            qrCode,
            expiresIn: 600
        });

    } catch (error) {
        console.error("MFA setup error:", error.name);

        return res.status(500).json({
            message: "Internal server error"
        });
    }
};

// Verify OTP and activate MFA
exports.enableMFA = async (req, res) => {
    try {
        res.set("Cache-Control", "no-store");

        const userId = req.session?.userId;

        if (!userId) {
            return res.status(401).json({
                message: "Unauthorized"
            });
        }

        const result = verifySchema.safeParse(req.body);

        if (!result.success) {
            return res.status(400).json({
                message: "Invalid OTP format"
            });
        }

        if (await rateLimit(userId, "verify")) {
            return res.status(429).json({
                message: "Too many verification attempts"
            });
        }

        const user = await User.findById(userId)
            .select("+mfaPendingSecret");

        if (!user || user.mfaEnabled) {
            return res.status(409).json({
                message: "MFA setup unavailable"
            });
        }

        if (
            !user.mfaPendingSecret ||
            !user.mfaPendingExpiresAt ||
            user.mfaPendingExpiresAt <= new Date()
        ) {
            return res.status(400).json({
                message: "MFA setup expired"
            });
        }

        const currentStep = Math.floor(
    Date.now() / 30000
);

const valid = verifyMFA(
    result.data.token,
    user.mfaPendingSecret
);

if (
    !valid ||
    Math.floor(Date.now() / 30000) !== currentStep
) {
    return res.status(400).json({
        message: "Invalid or expired OTP"
    });
}

        const updated = await User.updateOne(
            {
                _id: userId,
                mfaEnabled: { $ne: true },
                mfaPendingSecret: user.mfaPendingSecret,
                mfaPendingExpiresAt: { $gt: new Date() }
            },
            {
                $set: {
                    mfaEnabled: true,
                    mfaSecret: user.mfaPendingSecret,
                    mfaVerifiedAt: new Date(),
                    mfaLastUsedStep: currentStep,
                    mfaPendingSecret: null,
                    mfaPendingExpiresAt: null
                }
            }
        );

        if (!updated.modifiedCount) {
            return res.status(409).json({
                message: "MFA setup changed or expired"
            });
        }

        return res.status(200).json({
            message: "MFA enrollment successful",
            mfaEnabled: true
        });

    } catch (error) {
        console.error("MFA verification error:", error.name);

        return res.status(500).json({
            message: "Internal server error"
        });
    }
};

// Get current MFA status
exports.getMFAStatus = async (req, res) => {
    try {
        res.set("Cache-Control", "no-store");

        const userId = req.session?.userId;

        if (!userId) {
            return res.status(401).json({
                message: "Unauthorized"
            });
        }

        const user = await User.findById(userId)
            .select("mfaEnabled mfaVerifiedAt");

        if (!user) {
            return res.status(401).json({
                message: "Unauthorized"
            });
        }

        return res.status(200).json({
            mfaEnabled: user.mfaEnabled,
            mfaVerifiedAt: user.mfaVerifiedAt
        });

    } catch (error) {
        return res.status(500).json({
            message: "Internal server error"
        });
    }
};


exports.generateRecoveryCodes = async (req, res) => {
    try {
        res.set("Cache-Control", "no-store");

        const userId = req.session?.userId;

        if (!userId) {
            return res.status(401).json({
                message: "Authentication required"
            });
        }

        const { password, token } = req.body || {};

        if (
            typeof password !== "string" ||
            password.length === 0 ||
            password.length > 128 ||
            typeof token !== "string" ||
            !/^\d{6}$/.test(token)
        ) {
            return res.status(400).json({
                message: "Password and valid MFA code required"
            });
        }

        const user = await User.findById(userId)
            .select("+password +mfaSecret +mfaLastUsedStep");

        if (!user || !user.mfaEnabled) {
            return res.status(403).json({
                message: "MFA must be enabled"
            });
        }

        const validPassword = await argon2.verify(
            user.password,
            password
        );

        if (!validPassword) {
            return res.status(401).json({
                message: "Invalid credentials"
            });
        }

        const currentStep = Math.floor(Date.now() / 30000);

        const validToken = await verifyMFA(
            token,
            user.mfaSecret
        );

        if (
            !validToken ||
            Math.floor(Date.now() / 30000) !== currentStep
        ) {
            return res.status(401).json({
                message: "Invalid or expired MFA code"
            });
        }

        const codes = generateRecoveryCodes();
        const hashedCodes = await hashRecoveryCodes(codes);

        const updated = await User.updateOne(
            {
                _id: userId,
                password: user.password,
                mfaEnabled: true,
                mfaSecret: user.mfaSecret,
                $or: [
                    { mfaLastUsedStep: null },
                    { mfaLastUsedStep: { $lt: currentStep } }
                ]
            },
            {
                $set: {
                    recoveryCodes: hashedCodes,
                    recoveryCodesGeneratedAt: new Date(),
                    mfaLastUsedStep: currentStep
                }
            }
        );

        if (updated.modifiedCount !== 1) {
            return res.status(409).json({
                message: "MFA code already used or account changed"
            });
        }

        console.log("[MFA] Recovery codes generated");

        return res.status(200).json({
            message: "Recovery codes generated successfully",
            recoveryCodes: codes,
            totalCodes: codes.length,
            warning: "Save these codes securely. They will not be displayed again."
        });

    } catch (error) {
        console.error(
            "[MFA] Recovery generation failed:",
            error.name
        );

        return res.status(500).json({
            message: "Unable to generate recovery codes"
        });
    }
};

// ========================================
// RESTRICTED MFA ENROLLMENT ACTIVATION
// ========================================

exports.enableEnrollmentMFA = async (req, res) => {

    try {

        res.set("Cache-Control", "no-store");

        const userId = req.enrollmentUserId;

        const result = verifySchema.safeParse(req.body);

        if (!result.success) {

            return res.status(400).json({
                message: "Invalid OTP format"
            });

        }

        if (await rateLimit(userId, "enrollment-verify")) {

            return res.status(429).json({
                message: "Too many verification attempts"
            });

        }

        const user = await User.findById(userId)
            .select("+mfaPendingSecret +password");

        if (
            !user ||
            !user.isVerified ||
            user.mfaEnabled ||
            !user.mfaPendingSecret ||
            !user.mfaPendingExpiresAt ||
            user.mfaPendingExpiresAt <= new Date()
        ) {

            return res.status(403).json({
                message: "Enrollment unavailable or expired"
            });

        }

        const binding = require("crypto")
            .createHash("sha256")
            .update(user.mfaPendingSecret)
            .digest("hex");

        if (
            binding !==
            req.session.pendingEnrollment.secretBinding
        ) {

            return res.status(403).json({
                message: "Enrollment session mismatch"
            });

        }

        const currentStep = Math.floor(
            Date.now() / 30000
        );

        const validToken = await verifyMFA(
            result.data.token,
            user.mfaPendingSecret
        );

        if (
            !validToken ||
            Math.floor(Date.now() / 30000) !== currentStep
        ) {

            return res.status(400).json({
                message: "Invalid or expired OTP"
            });

        }

        if (
            req.session.pendingEnrollment.expiresAt
                <= Date.now()
        ) {

            return res.status(401).json({
                message: "Enrollment session expired"
            });

        }

        const updated = await User.updateOne(

            {
                _id: userId,

                password: user.password,

                isVerified: true,

                mfaEnabled: false,

                mfaPendingSecret: user.mfaPendingSecret,

                mfaPendingExpiresAt: {
                    $gt: new Date()
                }
            },

            {
                $set: {

                    mfaEnabled: true,

                    mfaSecret: user.mfaPendingSecret,

                    mfaVerifiedAt: new Date(),

                    mfaLastUsedStep: currentStep,

                    mfaPendingSecret: null,

                    mfaPendingExpiresAt: null

                }
            }

        );

        if (updated.modifiedCount !== 1) {

            return res.status(409).json({
                message: "Enrollment changed or expired"
            });

        }

        // Destroy restricted enrollment session
        await new Promise((resolve, reject) => {

            req.session.destroy(error => {

                if (error) reject(error);
                else resolve();

            });

        });

        res.clearCookie("authshield.sid", {

            path: "/",

            httpOnly: true,

            sameSite: "lax",

            secure:
                process.env.NODE_ENV === "production"

        });

        return res.status(200).json({

            message: "MFA enrollment successful. Please sign in again using a fresh authenticator code.",

            mfaEnabled: true,

            authenticated: false,

            loginRequired: true

        });

    } catch (error) {

        console.error(
            "[ENROLLMENT] Activation failed:",
            error.name
        );

        return res.status(500).json({
            message: "Unable to complete MFA enrollment"
        });

    }

};

    // ========================================
// RESTRICTED MFA ENROLLMENT SETUP
// ========================================

exports.setupEnrollmentMFA = async (req, res) => {

    try {

        res.set("Cache-Control", "no-store");

        const userId = req.enrollmentUserId;

        const result = setupSchema.safeParse(req.body);

        if (!result.success) {

            return res.status(400).json({
                message: "Password is required"
            });

        }

        if (await rateLimit(userId, "enrollment-setup")) {

            return res.status(429).json({
                message: "Too many setup requests"
            });

        }

        const user = await User.findById(userId)
            .select("+password");

        if (
            !user ||
            !user.isVerified ||
            user.mfaEnabled
        ) {

            return res.status(403).json({
                message: "Enrollment unavailable"
            });

        }

        const validPassword = await argon2.verify(
            user.password,
            result.data.password
        );

        if (!validPassword) {

            return res.status(401).json({
                message: "Invalid credentials"
            });

        }

        const { encryptedSecret, qrCode } =
            await generateMFA(user.email);

        const expiresAt = new Date(
            Math.min(
                req.session.pendingEnrollment.expiresAt,
                Date.now() + 600000
            )
        );

        if (expiresAt.getTime() <= Date.now()) {

            return res.status(401).json({
                message: "Enrollment session expired"
            });

        }

        const updated = await User.updateOne(

            {
                _id: userId,
                password: user.password,
                isVerified: true,
                mfaEnabled: false
            },

            {
                $set: {
                    mfaPendingSecret: encryptedSecret,
                    mfaPendingExpiresAt: expiresAt
                }
            }

        );

        if (updated.modifiedCount !== 1) {

            return res.status(409).json({
                message: "Enrollment unavailable"
            });

        }

        req.session.pendingEnrollment.secretBinding =
            require("crypto")
                .createHash("sha256")
                .update(encryptedSecret)
                .digest("hex");

        await new Promise((resolve, reject) => {

            req.session.save(error => {

                if (error) reject(error);
                else resolve();

            });

        });

        return res.status(200).json({

            message: "Scan QR code with authenticator",

            qrCode,

            expiresIn: Math.max(
                0,
                Math.floor(
                    (expiresAt.getTime() - Date.now()) / 1000
                )
            )

        });

    } catch (error) {

        console.error(
            "[ENROLLMENT] Setup failed:",
            error.name
        );

        return res.status(500).json({
            message: "Unable to initialize MFA enrollment"
        });

    }

};

