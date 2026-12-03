
const mongoose = require("mongoose");
const TrustedDevice = require("../models/TrustedDevice");

// Get all active trusted devices
exports.getDevices = async (req, res) => {
    try {
        const devices = await TrustedDevice.find({
            userId: req.session.userId,
            trusted: true,
            revokedAt: null,
            expiresAt: { $gt: new Date() }
        })
        .select("-deviceHash -__v")
        .sort({ lastSeen: -1 })
        .lean();

        return res.status(200).json({
            totalDevices: devices.length,
            devices
        });

    } catch (error) {
        console.error("Device retrieval failed:", error.name);

        return res.status(500).json({
            message: "Unable to retrieve devices"
        });
    }
};

// Revoke a specific trusted device
exports.revokeDevice = async (req, res) => {
    try {
        const { deviceId } = req.params;

        if (!mongoose.isValidObjectId(deviceId)) {
            return res.status(400).json({
                message: "Invalid device ID"
            });
        }

        const device = await TrustedDevice.findOneAndUpdate(
            {
                _id: deviceId,
                userId: req.session.userId,
                trusted: true,
                revokedAt: null,
                expiresAt: { $gt: new Date() }
            },
            {
                $set: {
                    trusted: false,
                    revokedAt: new Date()
                }
            },
            { new: true }
        );

        if (!device) {
            return res.status(404).json({
                message: "Active trusted device not found"
            });
        }

        return res.status(200).json({
            message: "Device revoked successfully"
        });

    } catch (error) {
        console.error("Device revocation failed:", error.name);

        return res.status(500).json({
            message: "Unable to revoke device"
        });
    }
};
