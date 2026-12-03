
const mongoose = require("mongoose");

const userSchema = new mongoose.Schema({

    // Basic user information
    name: {
        type: String,
        required: true,
        trim: true,
        maxlength: 100
    },

    email: {
        type: String,
        required: true,
        unique: true,
        lowercase: true,
        trim: true
    },

    password: {
        type: String,
        required: true,
        select: false
    },

    role: {
        type: String,
        enum: ["user", "admin"],
        default: "user"
    },

    isVerified: {
        type: Boolean,
        default: false
    },

    lastLogin: {
        type: Date,
        default: null
    },

    // Multi-Factor Authentication
    mfaEnabled: {
        type: Boolean,
        default: false
    },

    mfaSecret: {
        type: String,
        default: null,
        select: false
    },

    mfaPendingSecret: {
        type: String,
        default: null,
        select: false
    },

    mfaPendingExpiresAt: {
        type: Date,
        default: null
    },

    mfaVerifiedAt: {
        type: Date,
        default: null
    },

    // OTP replay prevention
    mfaLastUsedStep: {
        type: Number,
        default: null,
        select: false
    },

    // Hashed backup recovery codes
    recoveryCodes: {
        type: [
            {
                hash: {
                    type: String,
                    required: true
                },
                used: {
                    type: Boolean,
                    default: false
                },
                usedAt: {
                    type: Date,
                    default: null
                }
            }
        ],
        default: [],
        select: false
    },

    // Recovery code generation timestamp
    recoveryCodesGeneratedAt: {
        type: Date,
        default: null
    }

}, {
    timestamps: true
});

module.exports = mongoose.model("User", userSchema);
