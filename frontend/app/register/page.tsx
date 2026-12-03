
"use client";

import { useState, useEffect, FormEvent } from "react";
import { useRouter } from "next/navigation";
import Link from "next/link";

import {
    ShieldCheck,
    User,
    Mail,
    Lock,
    Eye,
    EyeOff,
    LoaderCircle,
    AlertCircle,
    CheckCircle,
    ArrowLeft,
    KeyRound
} from "lucide-react";

const API_URL =
    process.env.NEXT_PUBLIC_API_URL ||
    "";

export default function RegisterPage() {

    const router = useRouter();

    const [name, setName] = useState("");
    const [email, setEmail] = useState("");
    const [password, setPassword] = useState("");
    const [confirmPassword, setConfirmPassword] =
        useState("");

    const [otp, setOtp] = useState("");

    const [showPassword, setShowPassword] =
        useState(false);

    const [loading, setLoading] = useState(false);
    const [error, setError] = useState("");
    const [success, setSuccess] = useState("");

    const [stage, setStage] = useState<
        "REGISTER" | "VERIFY" | "SUCCESS"
    >("REGISTER");

    const [expiresAt, setExpiresAt] = useState(0);
    const [remaining, setRemaining] = useState(0);

    useEffect(() => {

        if (stage !== "VERIFY") return;

        const updateTimer = () => {
            setRemaining(
                Math.max(
                    0,
                    Math.ceil(
                        (expiresAt - Date.now()) / 1000
                    )
                )
            );
        };

        updateTimer();

        const timer = setInterval(updateTimer, 1000);

        return () => clearInterval(timer);

    }, [stage, expiresAt]);

    async function handleRegister(
        event: FormEvent<HTMLFormElement>
    ) {

        event.preventDefault();

        if (loading) return;

        setError("");
        setSuccess("");

        if (name.trim().length < 2) {
            setError("Enter a valid name.");
            return;
        }

        if (password.length < 15) {
            setError(
                "Password must contain at least 15 characters."
            );
            return;
        }

        if (password !== confirmPassword) {
            setError("Passwords do not match.");
            return;
        }

        setLoading(true);

        try {

            const response = await fetch(
                `${API_URL}/api/auth/register`,
                {
                    method: "POST",
                    headers: {
                        "Content-Type": "application/json"
                    },
                    credentials: "include",
                    body: JSON.stringify({
                        name: name.trim(),
                        email: email.trim().toLowerCase(),
                        password
                    })
                }
            );

            const data = await response
                .json()
                .catch(() => ({}));

            if (response.status === 429) {
                throw new Error(
                    "Too many requests. Please try again later."
                );
            }

            if (!response.ok) {
                throw new Error(
                    data.message || "Registration failed."
                );
            }

            if (data.verificationRequired !== true) {
                throw new Error(
                    "Unexpected registration response."
                );
            }

            const seconds =
                Number.isFinite(data.expiresIn)
                    ? Math.max(0, data.expiresIn)
                    : 300;

            setExpiresAt(
                Date.now() + seconds * 1000
            );

            setRemaining(seconds);

            setPassword("");
            setConfirmPassword("");
            setOtp("");

            setStage("VERIFY");

            setSuccess(
                "If registration is available, a verification code will be sent to your email."
            );

        } catch (err) {

            setError(
                err instanceof Error
                    ? err.message
                    : "Unable to connect to the server."
            );

        } finally {

            setLoading(false);

        }

    }

    async function handleVerify(
        event: FormEvent<HTMLFormElement>
    ) {

        event.preventDefault();

        if (loading) return;

        setError("");

        if (!/^\d{6}$/.test(otp)) {
            setError("Enter a valid six-digit OTP.");
            return;
        }

        if (Date.now() >= expiresAt) {
            setError(
                "Verification expired. Please register again."
            );
            return;
        }

        setLoading(true);

        try {

            const response = await fetch(
                `${API_URL}/api/auth/register/verify-email`,
                {
                    method: "POST",
                    headers: {
                        "Content-Type": "application/json"
                    },
                    credentials: "include",
                    body: JSON.stringify({ otp })
                }
            );

            const data = await response
                .json()
                .catch(() => ({}));

            if (response.status === 429) {
                throw new Error(
                    "Too many verification attempts. Try again later."
                );
            }

            if (!response.ok) {
                throw new Error(
                    data.message ||
                    "Invalid or expired verification code."
                );
            }

            if (data.loginRequired !== true) {
                throw new Error(
                    "Unexpected verification response."
                );
            }

            setOtp("");
            setError("");
            setSuccess(
                "Email verification completed. Please sign in."
            );

            setStage("SUCCESS");

        } catch (err) {

            setError(
                err instanceof Error
                    ? err.message
                    : "Email verification failed."
            );

        } finally {

            setLoading(false);

        }

    }

    function restartRegistration() {

        setStage("REGISTER");
        setOtp("");
        setPassword("");
        setConfirmPassword("");
        setError("");
        setSuccess("");
        setRemaining(0);
        setExpiresAt(0);

    }

    const inputClass =
        "w-full rounded-xl border border-slate-700 " +
        "bg-slate-950 py-3 pl-11 pr-4 text-white " +
        "outline-none transition focus:border-cyan-500 " +
        "placeholder:text-slate-600";

    return (

        <main className="min-h-screen bg-slate-950
            flex items-center justify-center p-6">

            <div className="w-full max-w-md">

                <div className="mb-8 text-center">

                    <div className="mx-auto mb-4 flex
                        h-16 w-16 items-center justify-center
                        rounded-2xl border border-cyan-500/30
                        bg-cyan-500/10">

                        <ShieldCheck
                            size={36}
                            className="text-cyan-400"
                        />

                    </div>

                    <h1 className="text-3xl font-bold
                        text-white">

                        AuthShield
                        <span className="text-cyan-400">
                            {" "}AI
                        </span>

                    </h1>

                    <p className="mt-2 text-sm text-slate-400">
                        Intelligent Identity Protection
                    </p>

                </div>

                <div className="rounded-2xl border
                    border-slate-800 bg-slate-900 p-8
                    shadow-2xl">

                    <div className="mb-6 flex gap-2">

                        <div className="h-1 flex-1
                            rounded-full bg-cyan-500" />

                        <div className={`h-1 flex-1
                            rounded-full ${
                                stage !== "REGISTER"
                                    ? "bg-cyan-500"
                                    : "bg-slate-700"
                            }`} />

                        <div className={`h-1 flex-1
                            rounded-full ${
                                stage === "SUCCESS"
                                    ? "bg-cyan-500"
                                    : "bg-slate-700"
                            }`} />

                    </div>

                    {error && (

                        <div role="alert"
                            className="mb-5 flex gap-3
                            rounded-xl border border-red-500/30
                            bg-red-500/10 p-3 text-sm
                            text-red-400">

                            <AlertCircle
                                size={20}
                                className="shrink-0"
                            />

                            <span>{error}</span>

                        </div>

                    )}

                    {success && stage !== "SUCCESS" && (

                        <div role="status"
                            className="mb-5 flex gap-3
                            rounded-xl border border-green-500/30
                            bg-green-500/10 p-3 text-sm
                            text-green-400">

                            <CheckCircle
                                size={20}
                                className="shrink-0"
                            />

                            <span>{success}</span>

                        </div>

                    )}

                    {stage === "REGISTER" && (

                        <>

                            <h2 className="text-2xl
                                font-semibold text-white">

                                Create account

                            </h2>

                            <p className="mb-6 mt-2
                                text-sm text-slate-400">

                                Register your secure identity.

                            </p>

                            <form
                                onSubmit={handleRegister}
                                className="space-y-4"
                            >

                                <div>

                                    <label htmlFor="name"
                                        className="mb-2 block
                                        text-sm text-slate-300">

                                        Full name

                                    </label>

                                    <div className="relative">

                                        <User className="absolute
                                            left-3 top-3.5
                                            text-slate-500"
                                            size={20} />

                                        <input
                                            id="name"
                                            type="text"
                                            value={name}
                                            onChange={e =>
                                                setName(e.target.value)
                                            }
                                            placeholder="Enter your name"
                                            autoComplete="name"
                                            minLength={2}
                                            maxLength={100}
                                            required
                                            className={inputClass}
                                        />

                                    </div>

                                </div>

                                <div>

                                    <label htmlFor="email"
                                        className="mb-2 block
                                        text-sm text-slate-300">

                                        Email address

                                    </label>

                                    <div className="relative">

                                        <Mail className="absolute
                                            left-3 top-3.5
                                            text-slate-500"
                                            size={20} />

                                        <input
                                            id="email"
                                            type="email"
                                            value={email}
                                            onChange={e =>
                                                setEmail(e.target.value)
                                            }
                                            placeholder="you@example.com"
                                            autoComplete="email"
                                            maxLength={254}
                                            required
                                            className={inputClass}
                                        />

                                    </div>

                                </div>

                                <div>

                                    <label htmlFor="password"
                                        className="mb-2 block
                                        text-sm text-slate-300">

                                        Password

                                    </label>

                                    <div className="relative">

                                        <Lock className="absolute
                                            left-3 top-3.5
                                            text-slate-500"
                                            size={20} />

                                        <input
                                            id="password"
                                            type={
                                                showPassword
                                                    ? "text"
                                                    : "password"
                                            }
                                            value={password}
                                            onChange={e =>
                                                setPassword(e.target.value)
                                            }
                                            placeholder="Create password"
                                            autoComplete="new-password"
                                            minLength={15}
                                            maxLength={128}
                                            required
                                            className={
                                                inputClass + " pr-12"
                                            }
                                        />

                                        <button
                                            type="button"
                                            aria-label={
                                                showPassword
                                                    ? "Hide password"
                                                    : "Show password"
                                            }
                                            onClick={() =>
                                                setShowPassword(
                                                    !showPassword
                                                )
                                            }
                                            className="absolute
                                                right-3 top-3.5
                                                text-slate-400"
                                        >

                                            {showPassword
                                                ? <EyeOff size={20} />
                                                : <Eye size={20} />
                                            }

                                        </button>

                                    </div>

                                    <p className="mt-2 text-xs
                                        text-slate-500">

                                        Minimum 15 characters

                                    </p>

                                </div>

                                <div>

                                    <label htmlFor="confirmPassword"
                                        className="mb-2 block
                                        text-sm text-slate-300">

                                        Confirm password

                                    </label>

                                    <div className="relative">

                                        <Lock className="absolute
                                            left-3 top-3.5
                                            text-slate-500"
                                            size={20} />

                                        <input
                                            id="confirmPassword"
                                            type="password"
                                            value={confirmPassword}
                                            onChange={e =>
                                                setConfirmPassword(
                                                    e.target.value
                                                )
                                            }
                                            placeholder="Confirm password"
                                            autoComplete="new-password"
                                            minLength={15}
                                            maxLength={128}
                                            required
                                            className={inputClass}
                                        />

                                    </div>

                                </div>

                                <button
                                    type="submit"
                                    disabled={loading}
                                    className="flex w-full
                                        items-center justify-center
                                        gap-2 rounded-xl bg-cyan-500
                                        py-3 font-semibold
                                        text-slate-950
                                        hover:bg-cyan-400
                                        disabled:opacity-50"
                                >

                                    {loading ? (

                                        <>
                                            <LoaderCircle
                                                size={20}
                                                className="animate-spin"
                                            />
                                            Processing...
                                        </>

                                    ) : "Create secure account"}

                                </button>

                            </form>

                            <p className="mt-6 text-center
                                text-sm text-slate-400">

                                Already registered?{" "}

                                <Link
                                    href="/"
                                    className="text-cyan-400
                                        hover:underline"
                                >
                                    Sign in
                                </Link>

                            </p>

                        </>

                    )}

                    {stage === "VERIFY" && (

                        <>

                            <div className="mb-5 flex h-12
                                w-12 items-center justify-center
                                rounded-xl bg-cyan-500/10">

                                <Mail
                                    className="text-cyan-400"
                                    size={26}
                                />

                            </div>

                            <h2 className="text-2xl
                                font-semibold text-white">

                                Verify your email

                            </h2>

                            <p className="mt-2 text-sm
                                text-slate-400">

                                Enter the six-digit verification
                                code for:

                            </p>

                            <p className="mb-6 mt-2 break-all
                                text-sm text-cyan-400">

                                {email}

                            </p>

                            <form
                                onSubmit={handleVerify}
                                className="space-y-5"
                            >

                                <label htmlFor="otp"
                                    className="block text-sm
                                    text-slate-300">

                                    Verification code

                                </label>

                                <div className="relative">

                                    <KeyRound
                                        className="absolute
                                        left-3 top-4
                                        text-slate-500"
                                        size={22}
                                    />

                                    <input
                                        id="otp"
                                        type="text"
                                        inputMode="numeric"
                                        autoComplete="one-time-code"
                                        value={otp}
                                        onChange={e =>
                                            setOtp(
                                                e.target.value
                                                    .replace(/\D/g, "")
                                                    .slice(0, 6)
                                            )
                                        }
                                        placeholder="000000"
                                        maxLength={6}
                                        required
                                        className={
                                            inputClass +
                                            " text-center text-2xl " +
                                            "tracking-[0.4em]"
                                        }
                                    />

                                </div>

                                <p className="text-center
                                    text-sm text-slate-400">

                                    {remaining > 0
                                        ? `Code expires in ${
                                            Math.floor(remaining / 60)
                                        }:${
                                            String(remaining % 60)
                                                .padStart(2, "0")
                                        }`
                                        : "Verification code expired"
                                    }

                                </p>

                                <button
                                    type="submit"
                                    disabled={
                                        loading ||
                                        remaining === 0 ||
                                        otp.length !== 6
                                    }
                                    className="flex w-full
                                        items-center justify-center
                                        gap-2 rounded-xl bg-cyan-500
                                        py-3 font-semibold
                                        text-slate-950
                                        hover:bg-cyan-400
                                        disabled:opacity-50"
                                >

                                    {loading ? (

                                        <>
                                            <LoaderCircle
                                                size={20}
                                                className="animate-spin"
                                            />
                                            Verifying...
                                        </>

                                    ) : "Verify email"}

                                </button>

                            </form>

                            <button
                                type="button"
                                disabled={loading}
                                onClick={restartRegistration}
                                className="mt-6 flex items-center
                                    gap-2 text-sm text-slate-400
                                    hover:text-white"
                            >

                                <ArrowLeft size={16} />
                                Restart registration

                            </button>

                        </>

                    )}

                    {stage === "SUCCESS" && (

                        <div className="py-6 text-center">

                            <CheckCircle
                                size={64}
                                className="mx-auto mb-5
                                    text-green-400"
                            />

                            <h2 className="text-2xl
                                font-bold text-white">

                                Verification completed

                            </h2>

                            <p className="mb-6 mt-3
                                text-sm text-slate-400">

                                {success}

                            </p>

                            <button
                                onClick={() =>
                                    router.replace("/")
                                }
                                className="w-full rounded-xl
                                    bg-cyan-500 py-3
                                    font-semibold text-slate-950
                                    hover:bg-cyan-400"
                            >

                                Continue to login

                            </button>

                        </div>

                    )}

                </div>

                <p className="mt-6 text-center
                    text-xs text-slate-600">

                    AuthShield AI | Intelligent Authentication

                </p>

            </div>

        </main>

    );

}

