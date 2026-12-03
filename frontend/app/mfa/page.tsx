
"use client";

import { useState } from "react";
import { ShieldCheck, Smartphone, Lock } from "lucide-react";
import Link from "next/link";

export default function MFAPage() {
    const [password, setPassword] = useState("");
    const [qrCode, setQrCode] = useState("");
    const [token, setToken] = useState("");
    const [message, setMessage] = useState("");
    const [error, setError] = useState("");
    const [loading, setLoading] = useState(false);
    const [enabled, setEnabled] = useState(false);

    const API = "/api/mfa";

    async function setupMFA() {
        setLoading(true);
        setError("");
        setMessage("");

        try {
            const response = await fetch(`${API}/setup`, {
                method: "POST",
                credentials: "include",
                headers: {
                    "Content-Type": "application/json"
                },
                body: JSON.stringify({ password })
            });

            const data = await response.json();

            if (!response.ok) {
                throw new Error(data.message || "Setup failed");
            }

            setQrCode(data.qrCode);
            setPassword("");
            setMessage("Scan the QR code using your authenticator.");

        } catch (err) {
            setError(
                err instanceof Error ? err.message : "Setup failed"
            );
        } finally {
            setLoading(false);
        }
    }

    async function enableMFA() {
        setLoading(true);
        setError("");
        setMessage("");

        try {
            const response = await fetch(`${API}/enable`, {
                method: "POST",
                credentials: "include",
                headers: {
                    "Content-Type": "application/json"
                },
                body: JSON.stringify({ token })
            });

            const data = await response.json();

            if (!response.ok) {
                throw new Error(data.message || "Verification failed");
            }

            setEnabled(true);
            setQrCode("");
            setToken("");
            setMessage("Multi-factor authentication enabled successfully!");

        } catch (err) {
            setError(
                err instanceof Error ? err.message : "Verification failed"
            );
        } finally {
            setLoading(false);
        }
    }

    return (
        <main className="min-h-screen bg-slate-950 text-white flex items-center justify-center p-6">

            <div className="w-full max-w-lg bg-slate-900 border border-slate-800 rounded-2xl p-8">

                <ShieldCheck className="text-blue-500 w-12 h-12 mx-auto mb-4" />

                <h1 className="text-2xl font-bold text-center">
                    Multi-Factor Authentication
                </h1>

                <p className="text-slate-400 text-center mt-2 mb-8">
                    Add an extra layer of security to your account.
                </p>

                {!qrCode && !enabled && (
                    <div>
                        <label className="block mb-2">
                            Confirm your password
                        </label>

                        <input
                            type="password"
                            value={password}
                            onChange={(e) => setPassword(e.target.value)}
                            placeholder="Enter your password"
                            className="w-full p-3 bg-slate-950 border border-slate-700 rounded-lg"
                        />

                        <button
                            onClick={setupMFA}
                            disabled={loading || !password}
                            className="w-full mt-4 bg-blue-600 p-3 rounded-lg font-semibold disabled:opacity-50"
                        >
                            {loading ? "Generating..." : "Generate QR Code"}
                        </button>
                    </div>
                )}

                {qrCode && !enabled && (
                    <div className="text-center">

                        <Smartphone className="mx-auto text-blue-400 mb-3" />

                        <p className="text-slate-300 mb-4">
                            Scan with Google Authenticator or Microsoft Authenticator.
                        </p>

                        <img
                            src={qrCode}
                            alt="MFA setup QR code"
                            className="mx-auto w-56 h-56 bg-white p-3 rounded-xl"
                        />

                        <input
                            type="text"
                            inputMode="numeric"
                            autoComplete="one-time-code"
                            maxLength={6}
                            value={token}
                            onChange={(e) =>
                                setToken(e.target.value.replace(/\D/g, ""))
                            }
                            placeholder="000000"
                            className="w-full mt-6 p-3 text-center text-2xl tracking-widest bg-slate-950 border border-slate-700 rounded-lg"
                        />

                        <button
                            onClick={enableMFA}
                            disabled={loading || token.length !== 6}
                            className="w-full mt-4 bg-green-600 p-3 rounded-lg font-semibold disabled:opacity-50"
                        >
                            {loading ? "Verifying..." : "Verify & Enable MFA"}
                        </button>
                    </div>
                )}

                {enabled && (
                    <div className="text-center text-green-400">
                        <Lock className="mx-auto mb-3" />
                        MFA enrollment completed
                    </div>
                )}

                {message && (
                    <div className="mt-4 p-3 bg-green-950 text-green-400 rounded-lg">
                        {message}
                    </div>
                )}

                {error && (
                    <div className="mt-4 p-3 bg-red-950 text-red-400 rounded-lg">
                        {error}
                    </div>
                )}

                <Link
                    href="/dashboard"
                    className="block text-center text-blue-400 mt-6"
                >
                    Back to Dashboard
                </Link>

            </div>
        </main>
    );
}
