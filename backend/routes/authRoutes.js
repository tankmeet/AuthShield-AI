const express = require("express");
const { rateLimit } = require("express-rate-limit");

const {
    register,
    login,
    verifyEnrollmentEmail,
    verifyRegistrationEmail
} = require("../controllers/authController");

const router = express.Router();


// ========================================
// REGISTRATION RATE LIMIT
// ========================================

const registerLimiter = rateLimit({

    windowMs: 15 * 60 * 1000,

    limit: 5,

    standardHeaders: "draft-7",

    legacyHeaders: false

});


// ========================================
// LOGIN RATE LIMIT
// ========================================

const loginLimiter = rateLimit({

    windowMs: 15 * 60 * 1000,

    limit: 20,

    standardHeaders: "draft-7",

    legacyHeaders: false

});


// ========================================
// REGISTRATION OTP RATE LIMIT
// ========================================

const registrationVerificationLimiter = rateLimit({

    windowMs: 15 * 60 * 1000,

    limit: 10,

    standardHeaders: "draft-7",

    legacyHeaders: false,

    message: {
        message: "Too many registration verification requests"
    }

});


// ========================================
// ENROLLMENT VERIFICATION RATE LIMIT
// ========================================

const enrollmentLimiter = rateLimit({

    windowMs: 15 * 60 * 1000,

    limit: 10,

    standardHeaders: "draft-7",

    legacyHeaders: false,

    message: {
        message: "Too many verification requests"
    }

});


// ========================================
// ORIGIN VERIFICATION
// ========================================

function verifyOrigin(req, res, next) {

    const allowedOrigin =
        process.env.FRONTEND_URL ||
        "http://localhost:3000";

    if (req.get("Origin") !== allowedOrigin) {

        return res.status(403).json({
            message: "Invalid request origin"
        });

    }

    next();

}


// ========================================
// USER REGISTRATION
// ========================================

router.post(

    "/register",

    verifyOrigin,

    registerLimiter,

    register

);


// ========================================
// REGISTRATION EMAIL VERIFICATION
// ========================================

router.post(

    "/register/verify-email",

    verifyOrigin,

    registrationVerificationLimiter,

    verifyRegistrationEmail

);


// ========================================
// USER LOGIN
// ========================================

router.post(

    "/login",

    verifyOrigin,

    loginLimiter,

    login

);


// ========================================
// MFA ENROLLMENT EMAIL VERIFICATION
// ========================================

router.post(

    "/enrollment/verify-email",

    verifyOrigin,

    enrollmentLimiter,

    verifyEnrollmentEmail

);


// ========================================
// AUTHENTICATED SESSION VERIFICATION
// ========================================

router.get("/me", (req, res) => {

    res.set("Cache-Control", "no-store");

    if (!req.session?.userId) {

        return res.status(401).json({
            message: "Authentication required"
        });

    }

    return res.status(200).json({

        authenticated: true,

        userId: req.session.userId

    });

});


// ========================================
// SECURE LOGOUT
// ========================================

router.post("/logout", verifyOrigin, (req, res) => {

    res.set("Cache-Control", "no-store");

    req.session.destroy((error) => {

        if (error) {

            return res.status(500).json({
                message: "Logout failed"
            });

        }

        res.clearCookie("authshield.sid", {

            path: "/",

            httpOnly: true,

            sameSite: "lax",

            secure:
                process.env.NODE_ENV === "production"

        });

        return res.status(200).json({
            message: "Logout successful"
        });

    });

});


// ========================================
// EXPORT ROUTER
// ========================================

module.exports = router;