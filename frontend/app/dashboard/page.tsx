
"use client";

import SecurityActivity from "../../components/SecurityActivity";
import AIHealth from "../../components/AIHealth";

import { useEffect, useState } from "react";
import { useRouter } from "next/navigation";
import Link from "next/link";

import {
  ShieldCheck,
  LogOut,
  Activity,
  Lock,
  Smartphone,
  MonitorSmartphone,
  KeyRound,
  ArrowRight,
  LoaderCircle
} from "lucide-react";

const API = "";

export default function Dashboard() {

  const router = useRouter();

  const [authenticated, setAuthenticated] = useState(false);
  const [error, setError] = useState("");
  const [loggingOut, setLoggingOut] = useState(false);


  // Verify authenticated session
  useEffect(() => {

    const controller = new AbortController();

    async function checkSession() {

      try {

        const response = await fetch(
          `${API}/api/auth/me`,
          {
            credentials: "include",
            cache: "no-store",
            signal: controller.signal
          }
        );

        if (response.status === 401) {
          router.replace("/");
          return;
        }

        if (!response.ok) {
          throw new Error("Session check failed");
        }

        if (!controller.signal.aborted) {
          setAuthenticated(true);
        }

      } catch {

        if (!controller.signal.aborted) {
          setError("Unable to verify your session.");
        }

      }

    }

    void checkSession();

    return () => {
      controller.abort();
    };

  }, [router]);


  // Secure logout
  async function logout() {

    if (loggingOut) return;

    setLoggingOut(true);
    setError("");

    try {

      const response = await fetch(
        `${API}/api/auth/logout`,
        {
          method: "POST",
          credentials: "include"
        }
      );

      if (response.status === 401) {
        setAuthenticated(false);
        router.replace("/");
        return;
      }

      if (!response.ok) {
        throw new Error("Logout failed");
      }

      setAuthenticated(false);
      router.replace("/");

    } catch {

      setError("Logout failed. Please try again.");

    } finally {

      setLoggingOut(false);

    }

  }


  // Session verification screen
  if (!authenticated) {

    return (

      <main className="min-h-screen bg-slate-950 text-white flex items-center justify-center gap-3">

        {!error && (

          <LoaderCircle
            className="animate-spin text-blue-500"
          />

        )}

        {error || "Verifying secure session..."}

      </main>

    );

  }


  return (

    <main className="min-h-screen bg-slate-950 text-white p-4 md:p-8">


      {/* Dashboard header */}

      <header className="flex flex-wrap justify-between items-center gap-4 border-b border-slate-800 pb-6">

        <div className="flex items-center gap-3">

          <ShieldCheck
            className="text-blue-500"
            size={36}
          />

          <h1 className="text-2xl font-bold">
            AuthShield AI
          </h1>

        </div>


        <button
          onClick={logout}
          disabled={loggingOut}
          className="flex items-center gap-2 bg-red-600 hover:bg-red-700 disabled:opacity-50 px-5 py-2 rounded-lg"
        >

          <LogOut size={18} />

          {loggingOut ? "Logging out..." : "Logout"}

        </button>

      </header>


      {/* Dashboard title */}

      <h2 className="text-3xl font-bold mt-10">

        Security Dashboard

      </h2>

      <p className="text-slate-400 mt-2">

        Intelligent authentication and threat monitoring.

      </p>


      {error && (

        <p role="alert" className="text-red-400 mt-4">

          {error}

        </p>

      )}


      {/* Authentication and AI health status */}

      <div className="grid grid-cols-1 md:grid-cols-3 gap-6 mt-8">


        {/* Authentication card */}

        <div className="bg-slate-900 border border-slate-800 rounded-xl p-6">

          <ShieldCheck
            className="text-green-400"
            size={30}
          />

          <h3 className="mt-4 text-lg font-semibold">
            Authentication
          </h3>

          <p className="text-green-400 mt-2">
            Verified session
          </p>

          <p className="text-xs text-slate-400 mt-3">
            Session verified when dashboard opened.
          </p>

        </div>


        {/* Session status card */}

        <div className="bg-slate-900 border border-slate-800 rounded-xl p-6">

          <Lock
            className="text-blue-400"
            size={30}
          />

          <h3 className="mt-4 text-lg font-semibold">
            Session Status
          </h3>

          <p className="text-green-400 mt-2">
            Active
          </p>

          <p className="text-xs text-slate-400 mt-3">
            Last verified on dashboard entry.
          </p>

        </div>


        {/* Live AI engine health monitoring */}

        <AIHealth />


      </div>


      {/* Security management */}

      <section className="mt-10">

        <h3 className="text-xl font-semibold mb-5">

          Security Management

        </h3>


        <div className="grid grid-cols-1 md:grid-cols-3 gap-6">


          {/* MFA management */}

          <Link
            href="/mfa"
            className="bg-slate-900 border border-slate-800 hover:border-blue-500 rounded-xl p-6 transition-colors"
          >

            <Smartphone
              size={30}
              className="text-blue-400"
            />

            <h4 className="text-lg font-semibold mt-4">

              Multi-Factor Authentication

            </h4>

            <p className="text-slate-400 text-sm mt-2">

              Configure authenticator protection.

            </p>

            <div className="flex items-center gap-2 text-blue-400 mt-5 text-sm">

              Manage MFA

              <ArrowRight size={16} />

            </div>

          </Link>


          {/* Trusted device management */}

          <Link
            href="/devices"
            className="bg-slate-900 border border-slate-800 hover:border-green-500 rounded-xl p-6 transition-colors"
          >

            <MonitorSmartphone
              size={30}
              className="text-green-400"
            />

            <h4 className="text-lg font-semibold mt-4">

              Trusted Devices

            </h4>

            <p className="text-slate-400 text-sm mt-2">

              Review and revoke trusted devices.

            </p>

            <div className="flex items-center gap-2 text-green-400 mt-5 text-sm">

              Manage Devices

              <ArrowRight size={16} />

            </div>

          </Link>


          {/* Recovery code management */}

          <Link
            href="/recovery"
            className="bg-slate-900 border border-slate-800 hover:border-amber-500 rounded-xl p-6 transition-colors"
          >

            <KeyRound
              size={30}
              className="text-amber-400"
            />

            <h4 className="text-lg font-semibold mt-4">

              Recovery Codes

            </h4>

            <p className="text-slate-400 text-sm mt-2">

              Generate backup authentication codes.

            </p>

            <div className="flex items-center gap-2 text-amber-400 mt-5 text-sm">

              Manage Recovery Codes

              <ArrowRight size={16} />

            </div>

          </Link>

        </div>

      </section>


      {/* Security activity and AI risk analytics */}

      <section className="mt-8 bg-slate-900 border border-slate-800 rounded-xl p-6">

        <div className="flex items-center gap-3">

          <Activity className="text-blue-400" />

          <h3 className="text-xl font-semibold">

            Security Activity

          </h3>

        </div>


        <SecurityActivity />


      </section>


      {/* Footer */}

      <footer className="text-center text-slate-500 text-xs mt-10 pb-4">

        AuthShield AI | Intelligent Authentication System

      </footer>


    </main>

  );

}

