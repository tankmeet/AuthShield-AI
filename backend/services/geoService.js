
const geoip = require("geoip-lite");
const net = require("net");

function normalizeIP(ip) {
    if (typeof ip !== "string") {
        return null;
    }

    return ip.replace(/^::ffff:/i, "").trim();
}

function getLocation(ipAddress) {

    const ip = normalizeIP(ipAddress);

    const unknownLocation = {
        country: null,
        region: null,
        city: null,
        latitude: null,
        longitude: null,
        timezone: null,
        available: false
    };

    if (!ip || !net.isIP(ip)) {
        return unknownLocation;
    }

    try {
        const geo = geoip.lookup(ip);

        if (!geo) {
            return unknownLocation;
        }

        return {
            country: geo.country || null,
            region: geo.region || null,
            city: geo.city || null,
            latitude: geo.ll?.[0] ?? null,
            longitude: geo.ll?.[1] ?? null,
            timezone: geo.timezone || null,
            available: true
        };

    } catch (error) {

        console.error(
            "[GEO] Lookup failed:",
            error.name
        );

        return unknownLocation;
    }
}

module.exports = {
    normalizeIP,
    getLocation
};
