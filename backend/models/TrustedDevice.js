
const mongoose = require("mongoose");

const trustedDeviceSchema = new mongoose.Schema(
    {
        userId: {
            type: mongoose.Schema.Types.ObjectId,
            ref: "User",
            required: true,
            index: true
        },

        deviceHash: {
            type: String,
            required: true,
            select: false
        },

        userAgent: {
            type: String,
            maxlength: 512
        },

        ipAddress: {
            type: String
        },

        deviceName: {
            type: String,
            default: "Unknown Device",
            maxlength: 100
        },

        trusted: {
            type: Boolean,
            default: false
        },

        firstSeen: {
            type: Date,
            default: Date.now
        },

        lastSeen: {
            type: Date,
            default: Date.now
        },

        expiresAt: {
            type: Date,
            required: true
        },

        revokedAt: {
            type: Date,
            default: null
        }
    },
    {
        timestamps: true
    }
);

trustedDeviceSchema.index(
    { userId: 1, deviceHash: 1 },
    { unique: true }
);

trustedDeviceSchema.index(
    { expiresAt: 1 },
    { expireAfterSeconds: 0 }
);

module.exports = mongoose.model(
    "TrustedDevice",
    trustedDeviceSchema
);
