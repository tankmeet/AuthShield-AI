
const EARTH_RADIUS_KM = 6371;
const MAX_TRAVEL_SPEED_KMH = 900;
const MIN_DISTANCE_KM = 500;

function toRadians(degrees) {
    return degrees * (Math.PI / 180);
}

function validLocation(location) {
    return (
        location?.available === true &&
        Number.isFinite(location.latitude) &&
        Number.isFinite(location.longitude) &&
        Math.abs(location.latitude) <= 90 &&
        Math.abs(location.longitude) <= 180
    );
}

// Calculate geographical distance
function calculateDistance(lat1, lon1, lat2, lon2) {

    const dLat = toRadians(lat2 - lat1);
    const dLon = toRadians(lon2 - lon1);

    const a =
        Math.sin(dLat / 2) ** 2 +
        Math.cos(toRadians(lat1)) *
        Math.cos(toRadians(lat2)) *
        Math.sin(dLon / 2) ** 2;

    const safeA = Math.max(0, Math.min(1, a));

    const c = 2 * Math.atan2(
        Math.sqrt(safeA),
        Math.sqrt(1 - safeA)
    );

    return EARTH_RADIUS_KM * c;
}

// Detect impossible travel
function detectImpossibleTravel(
    previousLocation,
    currentLocation,
    previousTime,
    currentTime = new Date()
) {

    const unknownResult = {
        distanceKm: null,
        travelSpeedKmh: null,
        impossibleTravel: false,
        assessed: false
    };

    if (
        !validLocation(previousLocation) ||
        !validLocation(currentLocation) ||
        !previousTime ||
        !currentTime
    ) {
        return unknownResult;
    }

    const timeDifferenceHours =
        (
            new Date(currentTime).getTime() -
            new Date(previousTime).getTime()
        ) / 3600000;

    if (
        !Number.isFinite(timeDifferenceHours) ||
        timeDifferenceHours <= 0
    ) {
        return unknownResult;
    }

    const distance = calculateDistance(
        previousLocation.latitude,
        previousLocation.longitude,
        currentLocation.latitude,
        currentLocation.longitude
    );

    const speed = distance / timeDifferenceHours;

    if (!Number.isFinite(speed)) {
        return unknownResult;
    }

    const impossibleTravel =
        distance >= MIN_DISTANCE_KM &&
        speed > MAX_TRAVEL_SPEED_KMH;

    return {
        distanceKm: Number(distance.toFixed(2)),
        travelSpeedKmh: Number(speed.toFixed(2)),
        impossibleTravel,
        assessed: true
    };
}

module.exports = {
    calculateDistance,
    detectImpossibleTravel
};
