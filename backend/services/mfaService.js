
const { authenticator } = require("otplib");
const QRCode = require("qrcode");
const crypto = require("crypto");

authenticator.options = {
    step: 30,
    digits: 6,
    window: 0
};

function getEncryptionKey() {
    const key = process.env.MFA_ENCRYPTION_KEY;

    if (!key || !/^[a-fA-F0-9]{64}$/.test(key)) {
        throw new Error("Invalid MFA encryption key");
    }

    return Buffer.from(key, "hex");
}

function encryptSecret(secret) {
    const iv = crypto.randomBytes(12);

    const cipher = crypto.createCipheriv(
        "aes-256-gcm",
        getEncryptionKey(),
        iv
    );

    const encrypted = Buffer.concat([
        cipher.update(secret, "utf8"),
        cipher.final()
    ]);

    return [
        iv.toString("hex"),
        cipher.getAuthTag().toString("hex"),
        encrypted.toString("hex")
    ].join(":");
}

function decryptSecret(value) {
    const [iv, tag, encrypted] = value.split(":");

    const decipher = crypto.createDecipheriv(
        "aes-256-gcm",
        getEncryptionKey(),
        Buffer.from(iv, "hex")
    );

    decipher.setAuthTag(Buffer.from(tag, "hex"));

    return Buffer.concat([
        decipher.update(Buffer.from(encrypted, "hex")),
        decipher.final()
    ]).toString("utf8");
}

async function generateMFA(email) {
    const secret = authenticator.generateSecret();

    const otpAuthUrl = authenticator.keyuri(
        email,
        "AuthShield AI",
        secret
    );

    const qrCode = await QRCode.toDataURL(otpAuthUrl);

    return {
        encryptedSecret: encryptSecret(secret),
        qrCode
    };
}

function verifyMFA(token, encryptedSecret) {
    if (typeof token !== "string" || !/^\d{6}$/.test(token)) {
        return false;
    }

    const secret = decryptSecret(encryptedSecret);

    return authenticator.verify({
        token,
        secret
    });
}

module.exports = {
    generateMFA,
    verifyMFA,
    encryptSecret,
    decryptSecret
};
