
"use client";

import { useEffect, useState } from "react";
import Link from "next/link";

interface Device {
    _id: string;
    deviceName: string;
    userAgent: string;
    ipAddress: string;
    trusted: boolean;
    firstSeen: string;
    lastSeen: string;
    expiresAt: string;
}

const API =
    process.env.NEXT_PUBLIC_API_URL ||
    "";

export default function DevicesPage() {

    const [devices, setDevices] = useState<Device[]>([]);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState("");
    const [message, setMessage] = useState("");
    const [revoking, setRevoking] = useState<string | null>(null);

    async function fetchDevices() {
        try {
            setLoading(true);
            setError("");

            const response = await fetch(
                `${API}/api/devices`,
                {
                    credentials: "include",
                    cache: "no-store"
                }
            );

            if (response.status === 401) {
                setDevices([]);
                setError("Please log in to view your devices.");
                return;
            }

            if (!response.ok) {
                throw new Error("Unable to load devices");
            }

            const data = await response.json();

            setDevices(data.devices || []);

        } catch {
            setError("Unable to connect to the server.");

        } finally {
            setLoading(false);
        }
    }

    useEffect(() => {
        fetchDevices();
    }, []);

    async function revokeDevice(deviceId: string) {

        const confirmed = window.confirm(
            "Are you sure you want to revoke this device?"
        );

        if (!confirmed) return;

        try {
            setRevoking(deviceId);
            setError("");
            setMessage("");

            const response = await fetch(
                `${API}/api/devices/${encodeURIComponent(deviceId)}`,
                {
                    method: "DELETE",
                    credentials: "include"
                }
            );

            const data = await response.json();

            if (!response.ok) {
                throw new Error(
                    data.message || "Device revocation failed"
                );
            }

            setMessage("Device revoked successfully.");

            await fetchDevices();

        } catch (err) {
            setError(
                err instanceof Error
                    ? err.message
                    : "Device revocation failed"
            );

        } finally {
            setRevoking(null);
        }
    }

    function formatDate(value: string) {
        return new Date(value).toLocaleString();
    }

    return (
        <main className="min-h-screen bg-slate-950 text-white p-6 md:p-10">

            <div className="max-w-6xl mx-auto">

                <div className="flex justify-between items-center mb-8">

                    <div>
                        <h1 className="text-3xl font-bold text-blue-400">
                            AuthShield AI
                        </h1>

                        <p className="text-slate-400">
                            Security Center
                        </p>
                    </div>

                    <Link
                        href="/dashboard"
                        className="bg-slate-800 px-4 py-2 rounded-lg"
                    >
                        Dashboard
                    </Link>

                </div>

                <h2 className="text-2xl font-bold">
                    Trusted Devices
                </h2>

                <p className="text-slate-400 mt-2 mb-6">
                    Monitor and manage your recognized devices.
                </p>

                <div className="grid grid-cols-1 md:grid-cols-2 gap-4 mb-8">

                    <div className="bg-slate-900 border border-slate-800 rounded-xl p-6">

                        <p className="text-slate-400">
                            Trusted Devices
                        </p>

                        <p className="text-4xl font-bold text-blue-400 mt-2">
                            {devices.length}
                        </p>

                    </div>

                    <div className="bg-slate-900 border border-slate-800 rounded-xl p-6">

                        <p className="text-slate-400">
                            Device Trust Duration
                        </p>

                        <p className="text-4xl font-bold text-green-400 mt-2">
                            30 Days
                        </p>

                    </div>

                </div>

                {error && (
                    <div className="bg-red-950 border border-red-800 p-4 rounded-lg mb-5">
                        {error}
                    </div>
                )}

                {message && (
                    <div className="bg-green-950 border border-green-800 p-4 rounded-lg mb-5">
                        {message}
                    </div>
                )}

                {loading ? (

                    <p className="text-slate-400">
                        Loading devices...
                    </p>

                ) : devices.length === 0 ? (

                    <div className="bg-slate-900 rounded-xl p-10 text-center">

                        <h3 className="text-xl font-semibold">
                            No trusted devices
                        </h3>

                        <p className="text-slate-400 mt-2">
                            No active trusted devices were found.
                        </p>

                    </div>

                ) : (

                    <div className="grid grid-cols-1 md:grid-cols-2 gap-5">

                        {devices.map((device) => (

                            <div
                                key={device._id}
                                className="bg-slate-900 border border-slate-800 rounded-xl p-6"
                            >

                                <div className="flex justify-between items-center mb-4">

                                    <h3 className="text-xl font-semibold">
                                        {device.deviceName}
                                    </h3>

                                    <span className="bg-green-950 text-green-400 px-3 py-1 rounded-full text-sm">
                                        Trusted
                                    </span>

                                </div>

                                <div className="space-y-3 text-sm text-slate-300 break-all">

                                    <p>
                                        <strong>Browser:</strong>{" "}
                                        {device.userAgent}
                                    </p>

                                    <p>
                                        <strong>IP Address:</strong>{" "}
                                        {device.ipAddress}
                                    </p>

                                    <p>
                                        <strong>First Seen:</strong>{" "}
                                        {formatDate(device.firstSeen)}
                                    </p>

                                    <p>
                                        <strong>Last Active:</strong>{" "}
                                        {formatDate(device.lastSeen)}
                                    </p>

                                    <p>
                                        <strong>Expires:</strong>{" "}
                                        {formatDate(device.expiresAt)}
                                    </p>

                                </div>

                                <button
                                    onClick={() => revokeDevice(device._id)}
                                    disabled={revoking !== null}
                                    className="mt-6 bg-red-950 border border-red-800 text-red-400 px-4 py-2 rounded-lg hover:bg-red-900 disabled:opacity-50"
                                >
                                    {revoking === device._id
                                        ? "Revoking..."
                                        : "Revoke Device"}
                                </button>

                            </div>

                        ))}

                    </div>

                )}

                <div className="mt-8 text-sm text-slate-400">
                    Trusted devices do not bypass mandatory MFA.
                    Revoking a device does not terminate existing sessions.
                </div>

            </div>

        </main>
    );
}

