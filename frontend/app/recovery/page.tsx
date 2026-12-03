
"use client";

import { useEffect, useState, type FormEvent } from "react";
import { useRouter } from "next/navigation";
import Link from "next/link";

import {
  ShieldCheck,
  KeyRound,
  Lock,
  Smartphone,
  Copy,
  Download,
  ArrowLeft,
  AlertTriangle,
  LoaderCircle,
  RefreshCw,
  CheckCircle
} from "lucide-react";

const API = "";

export default function RecoveryPage() {

  const router = useRouter();

  const [password, setPassword] = useState("");
  const [token, setToken] = useState("");
  const [codes, setCodes] = useState<string[]>([]);

  const [checking, setChecking] = useState(true);
  const [loading, setLoading] = useState(false);
  const [authorized, setAuthorized] = useState(false);

  const [message, setMessage] = useState("");
  const [success, setSuccess] = useState(false);


  // Verify authenticated session
  useEffect(() => {

    async function checkSession() {

      try {

        const response = await fetch(
          `${API}/api/auth/me`,
          {
            credentials: "include",
            cache: "no-store"
          }
        );

        if (response.status === 401) {
          router.replace("/");
          return;
        }

        if (!response.ok) {
          throw new Error("Session verification failed");
        }

        setAuthorized(true);

      } catch {

        setMessage("Unable to verify your session.");

      } finally {

        setChecking(false);
      }
    }

    void checkSession();

  }, [router]);


  // Generate recovery codes
  async function generateCodes(
    e: FormEvent<HTMLFormElement>
  ) {

    e.preventDefault();

    if (loading || !authorized) return;

    setMessage("");
    setSuccess(false);

    if (!password || !/^\d{6}$/.test(token)) {

      setMessage(
        "Enter your password and a valid 6-digit OTP."
      );

      return;
    }

    const confirmed = window.confirm(
      "Generating new recovery codes will invalidate all previous codes. Continue?"
    );

    if (!confirmed) return;

    setLoading(true);

    try {

      const response = await fetch(
        `${API}/api/mfa/recovery/generate`,
        {
          method: "POST",

          headers: {
            "Content-Type": "application/json"
          },

          credentials: "include",

          cache: "no-store",

          body: JSON.stringify({
            password,
            token
          })
        }
      );

      const data = await response.json();

      if (!response.ok) {

        setMessage(
          data.message || "Recovery code generation failed."
        );

        return;
      }

      if (
        !Array.isArray(data.recoveryCodes) ||
        data.recoveryCodes.length !== 10 ||
        !data.recoveryCodes.every(
          (code: unknown) =>
            typeof code === "string" &&
            /^[A-Fa-f0-9]{4}(-[A-Fa-f0-9]{4}){3}$/.test(code)
        )
      ) {

        setMessage("Unexpected server response.");
        return;
      }

      setCodes(data.recoveryCodes);

      setSuccess(true);

      setMessage(
        "10 recovery codes generated successfully."
      );

    } catch {

      setMessage(
        "Unable to connect to the authentication server."
      );

    } finally {

      setPassword("");
      setToken("");
      setLoading(false);
    }
  }


  // Copy recovery codes
  async function copyCodes() {

    if (!codes.length) return;

    try {

      await navigator.clipboard.writeText(
        codes.join("\n")
      );

      setSuccess(true);
      setMessage("Recovery codes copied.");

    } catch {

      setSuccess(false);
      setMessage("Unable to copy recovery codes.");
    }
  }


  // Download recovery codes
  function downloadCodes() {

    if (!codes.length) return;

    const content = [
      "AuthShield AI - MFA Recovery Codes",
      "",
      "Keep these codes private.",
      "Each code can only be used once.",
      "",
      ...codes
    ].join("\n");

    const blob = new Blob(
      [content],
      { type: "text/plain;charset=utf-8" }
    );

    const url = URL.createObjectURL(blob);

    const link = document.createElement("a");

    link.href = url;

    link.download =
      "AuthShield-Recovery-Codes.txt";

    document.body.appendChild(link);

    link.click();

    link.remove();

    setTimeout(
      () => URL.revokeObjectURL(url),
      1000
    );
  }


  if (checking) {

    return (

      <main className="min-h-screen bg-slate-950 text-white flex items-center justify-center">

        <LoaderCircle className="animate-spin mr-3" />

        Verifying session...

      </main>
    );
  }


  if (!authorized) {

    return (

      <main className="min-h-screen bg-slate-950 text-white flex flex-col items-center justify-center gap-4">

        <p>{message || "Authentication required."}</p>

        <Link href="/" className="text-blue-400">
          Return to Login
        </Link>

      </main>
    );
  }


  return (

    <main className="min-h-screen bg-slate-950 text-white p-6">

      <div className="max-w-3xl mx-auto">

        <header className="flex items-center justify-between border-b border-slate-800 pb-6 mb-8">

          <div className="flex items-center gap-3">

            <ShieldCheck className="text-blue-500" size={32} />

            <h1 className="text-2xl font-bold">
              AuthShield AI
            </h1>

          </div>

          <Link
            href="/dashboard"
            className="flex items-center gap-2 text-blue-400 hover:text-blue-300 text-sm"
          >

            <ArrowLeft size={18} />

            Dashboard

          </Link>

        </header>


        <div className="bg-slate-900 border border-slate-800 rounded-2xl p-6 md:p-8">

          <KeyRound
            size={42}
            className="text-amber-400 mb-4"
          />

          <h2 className="text-2xl font-bold mb-2">

            MFA Recovery Codes

          </h2>

          <p className="text-slate-400 mb-6">

            Generate backup authentication codes for
            situations where you lose access to your
            authenticator application.

          </p>


          <div className="bg-amber-950/30 border border-amber-900 rounded-xl p-4 mb-6">

            <div className="flex items-center gap-2 text-amber-400 font-semibold mb-2">

              <AlertTriangle size={20} />

              Important security information

            </div>

            <ul className="text-sm text-amber-200 space-y-2">

              <li>Each recovery code can only be used once.</li>

              <li>Generating new codes invalidates previous codes.</li>

              <li>Store your codes in a secure password manager.</li>

              <li>Codes cannot be retrieved after leaving this page.</li>

            </ul>

          </div>


          <form
            onSubmit={generateCodes}
            className="space-y-5"
          >

            <div>

              <label
                htmlFor="password"
                className="block text-sm mb-2"
              >

                Confirm your password

              </label>

              <div className="relative">

                <Lock
                  size={20}
                  className="absolute left-3 top-3.5 text-slate-400"
                />

                <input
                  id="password"
                  type="password"
                  value={password}
                  onChange={(e) =>
                    setPassword(e.target.value)
                  }
                  placeholder="Enter your account password"
                  autoComplete="current-password"
                  maxLength={128}
                  required
                  disabled={loading}
                  className="w-full bg-slate-950 border border-slate-700 rounded-lg py-3 pl-11 pr-4 outline-none focus:border-blue-500"
                />

              </div>

            </div>


            <div>

              <label
                htmlFor="token"
                className="block text-sm mb-2"
              >

                Authenticator OTP

              </label>

              <div className="relative">

                <Smartphone
                  size={20}
                  className="absolute left-3 top-3.5 text-slate-400"
                />

                <input
                  id="token"
                  type="text"
                  inputMode="numeric"
                  autoComplete="one-time-code"
                  pattern="[0-9]{6}"
                  maxLength={6}
                  value={token}
                  onChange={(e) =>
                    setToken(
                      e.target.value
                        .replace(/\D/g, "")
                        .slice(0, 6)
                    )
                  }
                  placeholder="000000"
                  required
                  disabled={loading}
                  className="w-full bg-slate-950 border border-slate-700 rounded-lg py-3 pl-11 pr-4 outline-none focus:border-blue-500"
                />

              </div>

            </div>


            <button
              type="submit"
              disabled={
                loading ||
                !password ||
                token.length !== 6
              }
              className="w-full bg-blue-600 hover:bg-blue-700 disabled:opacity-50 rounded-lg py-3 font-semibold flex items-center justify-center gap-2"
            >

              {loading ? (

                <>

                  <LoaderCircle
                    size={20}
                    className="animate-spin"
                  />

                  Generating...

                </>

              ) : (

                <>

                  <RefreshCw size={18} />

                  Generate New Recovery Codes

                </>

              )}

            </button>

          </form>


          {message && (

            <div
              role={success ? "status" : "alert"}
              className={`mt-5 p-3 rounded-lg text-sm ${
                success
                  ? "bg-green-950 text-green-400"
                  : "bg-red-950 text-red-400"
              }`}
            >

              {message}

            </div>

          )}


          {codes.length > 0 && (

            <section className="mt-8 border-t border-slate-800 pt-6">

              <div className="flex items-center gap-2 mb-4">

                <CheckCircle
                  size={22}
                  className="text-green-400"
                />

                <h3 className="text-xl font-bold">

                  Your Recovery Codes

                </h3>

              </div>


              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">

                {codes.map((code, index) => (

                  <div
                    key={index}
                    className="bg-slate-950 border border-slate-700 rounded-lg p-3 text-center font-mono text-sm tracking-wider"
                  >

                    {code}

                  </div>

                ))}

              </div>


              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 mt-5">

                <button
                  type="button"
                  onClick={copyCodes}
                  disabled={loading}
                  className="bg-slate-800 hover:bg-slate-700 rounded-lg py-3 flex items-center justify-center gap-2"
                >

                  <Copy size={18} />

                  Copy All Codes

                </button>


                <button
                  type="button"
                  onClick={downloadCodes}
                  disabled={loading}
                  className="bg-blue-600 hover:bg-blue-700 rounded-lg py-3 flex items-center justify-center gap-2"
                >

                  <Download size={18} />

                  Download Codes

                </button>

              </div>


              <p className="text-xs text-amber-400 mt-4">

                Downloaded codes are stored as plaintext.
                Move them to secure storage and delete
                unprotected copies.

              </p>

              <button
                type="button"
                disabled={loading}
                onClick={() => {
                  setCodes([]);
                  setMessage("");
                }}
                className="mt-5 w-full text-slate-400 hover:text-white text-sm"
              >

                Hide Recovery Codes

              </button>

            </section>

          )}

        </div>

        <p className="text-center text-slate-500 text-xs mt-6">

          AuthShield AI | Secure Recovery Management

        </p>

      </div>

    </main>
  );
}

