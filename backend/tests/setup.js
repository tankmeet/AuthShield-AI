
const path = require("node:path");

const result = require("dotenv").config({

    path: path.resolve(__dirname, "../.env.test"),

    override: true,

    quiet: true

});

if (result.error) {
    throw result.error;
}


// Validate isolated testing environment
if (process.env.NODE_ENV !== "test") {
    throw new Error("Invalid testing environment");
}


if (
    process.env.MONGO_URI !==
    "mongodb://127.0.0.1:27017/authshield_test"
) {
    throw new Error("Unsafe MongoDB test configuration");
}


if (
    process.env.REDIS_URL !==
    "redis://127.0.0.1:6379/15"
) {
    throw new Error("Unsafe Redis test configuration");
}
