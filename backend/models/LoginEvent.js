
const mongoose = require("mongoose");

const loginEventSchema = new mongoose.Schema({

    userId: {
        type: mongoose.Schema.Types.ObjectId,
        ref: "User",
        default: null
    },

    emailHash: {
        type: String,
        required: true
    },

    ipAddress: {
        type: String,
        required: true
    },


location: {
    country: {
        type: String,
        default: null
    },

    region: {
        type: String,
        default: null
    },

    city: {
        type: String,
        default: null
    },

    latitude: {
        type: Number,
        default: null
    },

    longitude: {
        type: Number,
        default: null
    },

    timezone: {
        type: String,
        default: null
    },

    available: {
        type: Boolean,
        default: false
    }
},

distanceKm: {
    type: Number,
    default: null
},

travelAssessed: {
    type: Boolean,
    default: false
},

travelSpeedKmh: {
    type: Number,
    default: null
},

impossibleTravel: {
    type: Boolean,
    default: false
},


    userAgent: {
        type: String,
        maxlength: 512,
        default: "Unknown"
    },

    status: {
        type: String,
        enum: ["SUCCESS", "FAILED", "BLOCKED"],
        required: true
    },

    failedAttempts: {
        type: Number,
        default: 0
    },

    loginHour: {
        type: Number,
        min: 0,
        max: 23,
        required: true
    },

    isNewDevice: {
        type: Number,
        enum: [0, 1],
        default: 0
    },

    isNewIP: {
        type: Number,
        enum: [0, 1],
        default: 0
    },

    requestsPerMinute: {
        type: Number,
        min: 0,
        default: 0
    },

    isUnusualLocation: {
        type: Number,
        enum: [0, 1],
        default: 0
    },

    riskScore: {
        type: Number,
        min: 0,
        max: 100,
        default: null
    },

    riskLevel: {
        type: String,
        enum: ["UNASSESSED", "LOW", "MEDIUM", "HIGH"],
        default: "UNASSESSED"
    },

    isAnomaly: {
        type: Boolean,
        default: null
    },

    anomalyScore: {
        type: Number,
        default: null
    },

    recommendation: {
        type: String,
        default: "REVIEW_REQUIRED"
    },

    algorithm: {
        type: String,
        default: null
    }

}, {
    timestamps: true
});

loginEventSchema.index({ userId: 1, createdAt: -1 });

loginEventSchema.index({
    emailHash: 1,
    status: 1,
    ipAddress: 1
});

loginEventSchema.index({
    emailHash: 1,
    status: 1,
    userAgent: 1
});

loginEventSchema.index(
    { createdAt: 1 },
    { expireAfterSeconds: 7776000 }
);

module.exports = mongoose.model(
    "LoginEvent",
    loginEventSchema
);
