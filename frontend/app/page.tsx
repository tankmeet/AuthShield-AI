
"use client";

import { useRouter } from "next/navigation";
import { useState, useEffect, type FormEvent } from "react";
import Link from "next/link";

import {
  ShieldCheck,
  Mail,
  Lock,
  Eye,
  EyeOff,
  Brain,
  LoaderCircle,
  Smartphone,
  ArrowLeft,
  KeyRound,
  QrCode,
  CheckCircle,
  AlertCircle
} from "lucide-react";

const API_URL = "";

type AuthStage =
  | "LOGIN"
  | "MFA"
  | "EMAIL_VERIFICATION"
  | "MFA_SETUP"
  | "MFA_ACTIVATION"
  | "ENROLLMENT_SUCCESS";

const recoveryPattern =
  /^[A-F0-9]{4}(-[A-F0-9]{4}){3}$/;

export default function LoginPage() {

  const router = useRouter();

  const [stage, setStage] =
    useState<AuthStage>("LOGIN");

  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");

  const [token, setToken] = useState("");
  const [emailOTP, setEmailOTP] = useState("");

  const [recoveryCode, setRecoveryCode] =
    useState("");

  const [useRecoveryCode, setUseRecoveryCode] =
    useState(false);

  const [recoveryAvailable, setRecoveryAvailable] =
    useState(false);

  const [showPassword, setShowPassword] =
    useState(false);

  const [qrCode, setQrCode] = useState("");

  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");

  const [expiresAt, setExpiresAt] = useState(0);
  const [remaining, setRemaining] = useState(0);

  // Enrollment countdown
  useEffect(() => {

    if (!expiresAt) return;

    const update = () => {

      setRemaining(
        Math.max(
          0,
          Math.ceil(
            (expiresAt - Date.now()) / 1000
          )
        )
      );

    };

    update();

    const timer = setInterval(update, 1000);

    return () => clearInterval(timer);

  }, [expiresAt]);

  function startTimer(seconds: number) {

    setExpiresAt(Date.now() + seconds * 1000);
    setRemaining(seconds);

  }

  function clearTimer() {

    setExpiresAt(0);
    setRemaining(0);

  }

  function formatRecoveryCode(value: string) {

    const cleaned = value
      .toUpperCase()
      .replace(/[^A-F0-9]/g, "")
      .slice(0, 16);

    return cleaned.match(/.{1,4}/g)?.join("-") || "";

  }

  function resetLogin(notice = "") {

    setStage("LOGIN");
    setPassword("");
    setToken("");
    setEmailOTP("");
    setRecoveryCode("");
    setQrCode("");

    setUseRecoveryCode(false);
    setRecoveryAvailable(false);
    setShowPassword(false);

    setError("");
    setMessage(notice);

    clearTimer();

  }

  async function request(
    endpoint: string,
    body: Record<string, string>
  ) {

    const response = await fetch(
      `${API_URL}${endpoint}`,
      {
        method: "POST",

        headers: {
          "Content-Type": "application/json"
        },

        credentials: "include",
        cache: "no-store",

        body: JSON.stringify(body)
      }
    );

    const data = await response
      .json()
      .catch(() => ({}));

    if (response.status === 429) {

      throw new Error(
        "Too many requests or verification attempts. " +
        "Please wait before trying again."
      );

    }

    if (response.status === 503) {

      throw new Error(
        "A required authentication service is unavailable. " +
        "Please try again later."
      );

    }

    if (!response.ok) {

      throw new Error(
        typeof data.message === "string"
          ? data.message
          : "Authentication request failed."
      );

    }

    return data;

  }

  // Password, TOTP and recovery login
  async function handleLogin() {

    const body: Record<string, string> = {
      email: email.trim().toLowerCase(),
      password
    };

    if (stage === "MFA") {

      if (useRecoveryCode) {

        if (!recoveryPattern.test(recoveryCode)) {

          throw new Error(
            "Enter a valid recovery code."
          );

        }

        body.recoveryCode = recoveryCode;

      } else {

        if (!/^\d{6}$/.test(token)) {

          throw new Error(
            "Enter a valid six-digit authenticator code."
          );

        }

        body.token = token;

      }

    }

    const data = await request(
      "/api/auth/login",
      body
    );

    // Restricted identity verification
    if (
      data.authenticated === false &&
      data.enrollmentRequired === true &&
      data.emailVerificationRequired === true
    ) {

      setStage("EMAIL_VERIFICATION");

      setEmailOTP("");
      setToken("");
      setRecoveryCode("");
      setPassword("");
      setShowPassword(false);

      startTimer(
        Number.isFinite(data.expiresIn)
          ? Math.max(0, data.expiresIn)
          : 300
      );

      setMessage(
        "Additional identity verification is required. " +
        "Check your email for the verification code."
      );

      return;

    }

    // Existing MFA account
    if (
      data.authenticated === false &&
      data.mfaRequired === true
    ) {

      setStage("MFA");
      setToken("");
      setRecoveryCode("");
      setShowPassword(false);
      setUseRecoveryCode(false);

      setRecoveryAvailable(
        data.recoveryCodeAvailable === true
      );

      clearTimer();

      setMessage(
        "Password accepted. Complete MFA to continue."
      );

      return;

    }

    // Fully authenticated
    if (data.authenticated === true) {

      setPassword("");
      setToken("");
      setEmailOTP("");
      setRecoveryCode("");
      setQrCode("");

      clearTimer();

      router.replace("/dashboard");

      return;

    }

    throw new Error(
      "Unexpected authentication response."
    );

  }

  // Email OTP verification
  async function handleEmailVerification() {

    if (!/^\d{6}$/.test(emailOTP)) {

      throw new Error(
        "Enter a valid six-digit email code."
      );

    }

    const data = await request(
      "/api/auth/enrollment/verify-email",
      {
        otp: emailOTP
      }
    );

    if (
      data.authenticated !== false ||
      data.mfaEnrollmentRequired !== true
    ) {

      throw new Error(
        "Unexpected enrollment response."
      );

    }

    setEmailOTP("");
    setPassword("");

    setStage("MFA_SETUP");

    startTimer(
      Number.isFinite(data.expiresIn)
        ? Math.max(0, data.expiresIn)
        : 600
    );

    setMessage(
      "Email verified. Confirm your password " +
      "to configure your authenticator."
    );

  }

  // Generate restricted enrollment QR code
  async function handleMFASetup() {

    if (!password) {

      throw new Error(
        "Please confirm your password."
      );

    }

    const data = await request(
      "/api/mfa/enrollment/setup",
      {
        password
      }
    );

    if (
      typeof data.qrCode !== "string" ||
      !/^data:image\/png;base64,[A-Za-z0-9+/=]+$/
        .test(data.qrCode)
    ) {

      throw new Error(
        "Unable to generate a valid MFA QR code."
      );

    }

    setQrCode(data.qrCode);
    setPassword("");
    setShowPassword(false);
    setToken("");

    setStage("MFA_ACTIVATION");

    if (Number.isFinite(data.expiresIn)) {

      startTimer(Math.max(0, data.expiresIn));

    }

    setMessage(
      "Scan the QR code with Google Authenticator " +
      "and enter the current six-digit code."
    );

  }

  // Activate MFA
  async function handleMFAActivation() {

    if (!/^\d{6}$/.test(token)) {

      throw new Error(
        "Enter a valid authenticator code."
      );

    }

    const data = await request(
      "/api/mfa/enrollment/enable",
      {
        token
      }
    );

    if (
      data.mfaEnabled !== true ||
      data.authenticated !== false ||
      data.loginRequired !== true
    ) {

      throw new Error(
        "Unexpected MFA activation response."
      );

    }

    setToken("");
    setPassword("");
    setQrCode("");

    clearTimer();

    setStage("ENROLLMENT_SUCCESS");

    setMessage(
      "MFA activated successfully. Sign in again " +
      "using a fresh authenticator code."
    );

  }

  const enrollmentStage =
    stage === "EMAIL_VERIFICATION" ||
    stage === "MFA_SETUP" ||
    stage === "MFA_ACTIVATION";

  const expired =
    enrollmentStage &&
    expiresAt > 0 &&
    remaining === 0;

  async function handleSubmit(
    event: FormEvent<HTMLFormElement>
  ) {

    event.preventDefault();

    if (loading) return;

    setError("");
    setMessage("");

    if (
      enrollmentStage &&
      Date.now() >= expiresAt
    ) {

      setError(
        "Enrollment session expired. Please sign in again."
      );

      return;

    }

    setLoading(true);

    try {

      switch (stage) {

        case "LOGIN":
        case "MFA":

          await handleLogin();
          break;

        case "EMAIL_VERIFICATION":

          await handleEmailVerification();
          break;

        case "MFA_SETUP":

          await handleMFASetup();
          break;

        case "MFA_ACTIVATION":

          await handleMFAActivation();
          break;

      }

    } catch (err) {

      setError(
        err instanceof Error
          ? err.message
          : "Unable to connect to authentication server."
      );

      setToken("");
      setEmailOTP("");
      setRecoveryCode("");

    } finally {

      setLoading(false);

    }

  }

  const titles: Record<AuthStage, string> = {

    LOGIN: "Welcome back",

    MFA: useRecoveryCode
      ? "Recovery Authentication"
      : "Two-Factor Authentication",

    EMAIL_VERIFICATION: "Verify your identity",

    MFA_SETUP: "Configure MFA",

    MFA_ACTIVATION: "Activate MFA",

    ENROLLMENT_SUCCESS: "MFA activated"

  };

  const buttonLabels: Record<AuthStage, string> = {

    LOGIN: "Secure Sign In",

    MFA: "Verify & Sign In",

    EMAIL_VERIFICATION: "Verify Email Code",

    MFA_SETUP: "Generate QR Code",

    MFA_ACTIVATION: "Activate MFA",

    ENROLLMENT_SUCCESS: "Continue to Login"

  };

  const inputClass =
    "w-full bg-slate-950 border border-slate-700 " +
    "rounded-lg py-3 px-4 outline-none " +
    "focus:border-blue-500 disabled:opacity-50";

  const codeClass =
    inputClass +
    " text-center text-2xl tracking-[0.35em]";

  return (

    <main className="min-h-screen flex items-center
      justify-center bg-slate-950 text-white p-6">

      <div className="w-full max-w-md">

        <div className="flex items-center
          justify-center gap-3 mb-8">

          <ShieldCheck
            className="w-10 h-10 text-blue-500"
          />

          <h1 className="text-3xl font-bold">
            AuthShield AI
          </h1>

        </div>

        <div className="bg-slate-900 border
          border-slate-800 rounded-2xl p-8 shadow-2xl">

          {stage === "EMAIL_VERIFICATION" && (

            <Mail className="w-12 h-12
              text-blue-400 mx-auto mb-4" />

          )}

          {stage === "MFA" && (

            <Smartphone className="w-12 h-12
              text-blue-400 mx-auto mb-4" />

          )}

          {stage === "MFA_SETUP" && (

            <ShieldCheck className="w-12 h-12
              text-blue-400 mx-auto mb-4" />

          )}

          {stage === "MFA_ACTIVATION" && (

            <QrCode className="w-12 h-12
              text-blue-400 mx-auto mb-4" />

          )}

          {stage === "ENROLLMENT_SUCCESS" && (

            <CheckCircle className="w-16 h-16
              text-green-400 mx-auto mb-4" />

          )}

          <h2 className="text-2xl font-bold text-center">

            {titles[stage]}

          </h2>

          <p className="text-slate-400
            text-center mt-2 mb-6 text-sm">

            Secure authentication platform

          </p>

          {message && (

            <div role="status"
              className="bg-blue-950/40 border
              border-blue-900 rounded-lg p-3
              mb-5 text-sm text-blue-300">

              {message}

            </div>

          )}

          {error && (

            <div role="alert"
              className="flex gap-2 bg-red-950/50
              border border-red-900 rounded-lg
              p-3 mb-5 text-sm text-red-400">

              <AlertCircle
                size={18}
                className="shrink-0"
              />

              {error}

            </div>

          )}

          {enrollmentStage && (

            <div className="mb-5 text-center
              text-sm text-amber-400">

              {expired
                ? "Enrollment expired"
                : `Time remaining: ${
                    Math.floor(remaining / 60)
                  }:${
                    String(remaining % 60)
                      .padStart(2, "0")
                  }`
              }

            </div>

          )}

          {stage === "ENROLLMENT_SUCCESS" ? (

            <button
              type="button"
              onClick={() =>
                resetLogin(
                  "MFA enabled. Sign in using your password."
                )
              }
              className="w-full bg-blue-600
                hover:bg-blue-700 rounded-lg
                py-3 font-semibold"
            >

              Continue to Login

            </button>

          ) : (

            <form
              onSubmit={handleSubmit}
              className="space-y-5"
            >

              {stage === "LOGIN" && (

                <div>

                  <label
                    htmlFor="email"
                    className="block text-sm mb-2"
                  >

                    Email address

                  </label>

                  <div className="relative">

                    <Mail className="absolute left-3
                      top-3.5 w-5 h-5 text-slate-400" />

                    <input
                      id="email"
                      type="email"
                      value={email}
                      onChange={e =>
                        setEmail(e.target.value)
                      }
                      autoComplete="username"
                      maxLength={254}
                      required
                      disabled={loading}
                      placeholder="Enter your email"
                      className={inputClass + " pl-11"}
                    />

                  </div>

                </div>

              )}

              {(stage === "LOGIN" ||
                stage === "MFA_SETUP") && (

                <div>

                  <label
                    htmlFor="password"
                    className="block text-sm mb-2"
                  >

                    {stage === "MFA_SETUP"
                      ? "Confirm password"
                      : "Password"}

                  </label>

                  <div className="relative">

                    <Lock className="absolute left-3
                      top-3.5 w-5 h-5 text-slate-400" />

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
                      autoComplete="current-password"
                      maxLength={128}
                      required
                      disabled={loading}
                      placeholder="Enter your password"
                      className={
                        inputClass + " pl-11 pr-12"
                      }
                    />

                    <button
                      type="button"
                      disabled={loading}
                      aria-label={
                        showPassword
                          ? "Hide password"
                          : "Show password"
                      }
                      onClick={() =>
                        setShowPassword(!showPassword)
                      }
                      className="absolute right-3
                        top-3.5 text-slate-400"
                    >

                      {showPassword
                        ? <EyeOff size={20} />
                        : <Eye size={20} />}

                    </button>

                  </div>

                </div>

              )}

              {stage === "EMAIL_VERIFICATION" && (

                <div>

                  <p className="text-sm text-slate-400
                    text-center mb-4 break-all">

                    Verification requested for {email}

                  </p>

                  <label
                    htmlFor="emailOTP"
                    className="block text-sm mb-2"
                  >

                    Email verification code

                  </label>

                  <input
                    id="emailOTP"
                    type="text"
                    inputMode="numeric"
                    autoComplete="one-time-code"
                    pattern="[0-9]{6}"
                    maxLength={6}
                    value={emailOTP}
                    onChange={e =>
                      setEmailOTP(
                        e.target.value
                          .replace(/\D/g, "")
                          .slice(0, 6)
                      )
                    }
                    placeholder="000000"
                    required
                    disabled={loading || expired}
                    className={codeClass}
                  />

                </div>

              )}

              {stage === "MFA_ACTIVATION" && (

                <div className="text-center">

                  {!expired && qrCode && (

                    <div className="inline-block
                      bg-white p-3 rounded-xl mb-4">

                      {/* eslint-disable-next-line @next/next/no-img-element */}
                      <img
                        src={qrCode}
                        alt="MFA enrollment QR code"
                        width={220}
                        height={220}
                      />

                    </div>

                  )}

                  <p className="text-sm
                    text-slate-400 mb-3">

                    Scan using Google Authenticator
                    or Microsoft Authenticator.

                  </p>

                  <p className="text-xs text-amber-400">

                    Keep this QR code private.

                  </p>

                </div>

              )}

              {(
                stage === "MFA_ACTIVATION" ||
                (stage === "MFA" && !useRecoveryCode)
              ) && (

                <div>

                  <label
                    htmlFor="token"
                    className="block text-sm mb-2"
                  >

                    Authenticator code

                  </label>

                  <input
                    id="token"
                    type="text"
                    inputMode="numeric"
                    autoComplete="one-time-code"
                    pattern="[0-9]{6}"
                    maxLength={6}
                    value={token}
                    onChange={e =>
                      setToken(
                        e.target.value
                          .replace(/\D/g, "")
                          .slice(0, 6)
                      )
                    }
                    placeholder="000000"
                    required
                    disabled={loading || expired}
                    className={codeClass}
                  />

                </div>

              )}

              {stage === "MFA" &&
                useRecoveryCode && (

                <div>

                  <label
                    htmlFor="recoveryCode"
                    className="block text-sm mb-2"
                  >

                    Recovery code

                  </label>

                  <input
                    id="recoveryCode"
                    type="text"
                    value={recoveryCode}
                    onChange={e =>
                      setRecoveryCode(
                        formatRecoveryCode(
                          e.target.value
                        )
                      )
                    }
                    placeholder="XXXX-XXXX-XXXX-XXXX"
                    maxLength={19}
                    autoComplete="off"
                    spellCheck={false}
                    required
                    disabled={loading}
                    className={
                      inputClass +
                      " text-center font-mono"
                    }
                  />

                  <p className="mt-3 text-xs
                    text-amber-400">

                    Each recovery code can only be
                    used once.

                  </p>

                </div>

              )}

              <button
                type="submit"
                disabled={loading || expired}
                className="w-full bg-blue-600
                  hover:bg-blue-700 disabled:opacity-50
                  rounded-lg py-3 font-semibold
                  flex items-center justify-center gap-2"
              >

                {loading ? (

                  <>

                    <LoaderCircle
                      size={20}
                      className="animate-spin"
                    />

                    Processing...

                  </>

                ) : buttonLabels[stage]}

              </button>

              {stage === "MFA" &&
                recoveryAvailable && (

                <button
                  type="button"
                  disabled={loading}
                  onClick={() => {

                    setUseRecoveryCode(
                      !useRecoveryCode
                    );

                    setToken("");
                    setRecoveryCode("");
                    setError("");

                  }}
                  className="w-full flex items-center
                    justify-center gap-2
                    text-amber-400 text-sm"
                >

                  <KeyRound size={16} />

                  {useRecoveryCode
                    ? "Use authenticator instead"
                    : "Use a recovery code instead"}

                </button>

              )}

              {stage !== "LOGIN" && (

                <button
                  type="button"
                  disabled={loading}
                  onClick={() => resetLogin()}
                  className="w-full flex items-center
                    justify-center gap-2
                    text-blue-400 text-sm"
                >

                  <ArrowLeft size={16} />

                  Back to Login

                </button>

              )}

            </form>

          )}

          {stage === "LOGIN" && (

            <p className="text-center
              text-sm text-slate-400 mt-6">

              Don't have an account?{" "}

              <Link
                href="/register"
                className="text-blue-400 hover:underline"
              >

                Create account

              </Link>

            </p>

          )}

          <div className="border-t border-slate-800
            mt-8 pt-5">

            <div className="flex justify-center
              items-center gap-2 text-slate-400 text-sm">

              <Brain size={18}
                className="text-blue-400" />

              AI Risk Engine - Integrated

            </div>

          </div>

        </div>

        <p className="text-center text-slate-500
          text-xs mt-6">

          AuthShield AI | Intelligent Authentication System

        </p>

      </div>

    </main>

  );

}
