
const session = require("express-session");
const { RedisStore } = require("connect-redis");
const { redisClient } = require("./redis");

if (!process.env.SESSION_SECRET) {
    throw new Error("SESSION_SECRET is required");
}

const isProduction = process.env.NODE_ENV === "production";

const sessionMiddleware = session({

    store: new RedisStore({
        client: redisClient,
        prefix: "authshield:session:"
    }),

    name: "authshield.sid",

    secret: process.env.SESSION_SECRET,

    resave: false,

    saveUninitialized: false,

    rolling: false,

    cookie: {
        httpOnly: true,
        secure: isProduction,
        sameSite: "lax",
        maxAge: 30 * 60 * 1000,
        path: "/"
    }

});

module.exports = sessionMiddleware;
