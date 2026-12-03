
const crypto = require("crypto");
const argon2 = require("argon2");

const RECOVERY_CODE_COUNT = 10;


// Generate secure recovery codes
function generateRecoveryCodes() {

    const codes = new Set();

    while (codes.size < RECOVERY_CODE_COUNT) {

        const raw = crypto
            .randomBytes(8)
            .toString("hex")
            .toUpperCase();

        const formatted = raw
            .match(/.{4}/g)
            .join("-");

        codes.add(formatted);

    }

    return [...codes];

}


// Normalize recovery code
function normalizeRecoveryCode(code) {

    if (typeof code !== "string") {
        return null;
    }

    const normalized = code
        .trim()
        .toUpperCase()
        .replace(/-/g, "");

    if (!/^[A-F0-9]{16}$/.test(normalized)) {
        return null;
    }

    return normalized;

}


// Hash recovery codes before database storage
async function hashRecoveryCodes(codes) {

    const hashes = [];

    for (const code of codes) {

        const normalized = normalizeRecoveryCode(code);

        if (!normalized) {
            throw new Error("Invalid recovery code");
        }

        const hash = await argon2.hash(normalized, {
            type: argon2.argon2id
        });

        hashes.push({
            hash,
            used: false,
            usedAt: null
        });

    }

    return hashes;

}


// Find a matching unused recovery code
async function verifyRecoveryCode(code, storedCodes) {

    const normalized = normalizeRecoveryCode(code);

    if (!normalized || !Array.isArray(storedCodes)) {
        return -1;
    }

    for (let i = 0; i < storedCodes.length; i++) {

        const entry = storedCodes[i];

        if (entry.used) {
            continue;
        }

        const valid = await argon2.verify(
            entry.hash,
            normalized
        );

        if (valid) {
            return i;
        }

    }

    return -1;

}


// Atomically consume a recovery code
async function consumeRecoveryCode(user, code) {

    const User = require("../models/User");

    const index = await verifyRecoveryCode(
        code,
        user.recoveryCodes
    );

    if (index === -1) {
        return false;
    }

    const entry = user.recoveryCodes[index];

    const result = await User.updateOne(
        {
            _id: user._id,

            mfaEnabled: true,

            mfaSecret: user.mfaSecret,

            password: user.password,

            recoveryCodes: {
                $elemMatch: {
                    _id: entry._id,
                    hash: entry.hash,
                    used: false
                }
            }
        },
        {
            $set: {
                "recoveryCodes.$.used": true,
                "recoveryCodes.$.usedAt": new Date()
            }
        }
    );

    return result.modifiedCount === 1;

}


// Export recovery services
module.exports = {

    generateRecoveryCodes,

    normalizeRecoveryCode,

    hashRecoveryCodes,

    verifyRecoveryCode,

    consumeRecoveryCode

};
