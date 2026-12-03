
"use client";

import { useEffect, useState } from "react";
import {
  Brain,
  CheckCircle,
  AlertTriangle,
  WifiOff,
  LoaderCircle
} from "lucide-react";

type HealthData = {
  status: "ONLINE" | "DEGRADED" | "UNAVAILABLE";
  online: boolean;
  healthy: boolean;
  modelLoaded: boolean | null;
  algorithm: string;
  responseTimeMs: number;
  checkedAt: string;
};

export default function AIHealth() {

  const [health, setHealth] = useState<HealthData | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  useEffect(() => {

    let active = true;
    let checking = false;

    const controller = new AbortController();

    async function checkHealth() {

      if (checking) return;

      checking = true;

      try {

        const response = await fetch(
          "/api/security/health",
          {
            credentials: "include",
            cache: "no-store",
            signal: AbortSignal.any([
              controller.signal,
              AbortSignal.timeout(6000)
            ])
          }
        );

        if (!response.ok) {

          throw new Error(
            response.status === 401
              ? "Session expired. Please log in again."
              : "Health check unavailable."
          );

        }

        const result: HealthData = await response.json();

        if (active) {
          setHealth(result);
          setError("");
        }

      } catch (err) {

        if (active) {

          setHealth(null);

          setError(
            err instanceof Error
              ? err.message
              : "Unable to check AI health."
          );

        }

      } finally {

        checking = false;

        if (active) {
          setLoading(false);
        }

      }

    }

    void checkHealth();

    const interval = setInterval(
      checkHealth,
      10000
    );

    return () => {
      active = false;
      controller.abort();
      clearInterval(interval);
    };

  }, []);


  const isOnline =
    health?.status === "ONLINE";

  const isDegraded =
    health?.status === "DEGRADED";

  const statusColor = isOnline
    ? "text-green-400"
    : isDegraded
    ? "text-yellow-400"
    : "text-red-400";


  return (

    <div className="bg-slate-900 border border-slate-800 rounded-xl p-6">

      <div className="flex items-center justify-between">

        <Brain
          className="text-purple-400"
          size={30}
        />

        {loading ? (

          <LoaderCircle
            className="animate-spin text-slate-400"
            size={22}
          />

        ) : isOnline ? (

          <CheckCircle
            className="text-green-400"
            size={22}
          />

        ) : isDegraded ? (

          <AlertTriangle
            className="text-yellow-400"
            size={22}
          />

        ) : (

          <WifiOff
            className="text-red-400"
            size={22}
          />

        )}

      </div>


      <h3 className="text-lg font-semibold mt-4">
        AI Risk Engine
      </h3>


      {loading ? (

        <p className="text-slate-400 mt-2">
          Checking AI engine...
        </p>

      ) : error ? (

        <p className="text-red-400 mt-2">
          {error}
        </p>

      ) : (

        <>

          <div className="flex items-center gap-2 mt-2">

            <span className={`w-2.5 h-2.5 rounded-full ${
              isOnline
                ? "bg-green-500"
                : isDegraded
                ? "bg-yellow-500"
                : "bg-red-500"
            }`} />

            <p className={`font-bold ${statusColor}`}>
              {health?.status}
            </p>

          </div>


          <div className="space-y-2 mt-4 text-sm">

            <p className="text-slate-400">

              Algorithm:{" "}

              <span className="text-slate-200">
                {health?.algorithm ?? "Unknown"}
              </span>

            </p>


            <p className="text-slate-400">

              Model:{" "}

              <span className={
                health?.modelLoaded === true
                  ? "text-green-400"
                  : "text-slate-400"
              }>

                {health?.modelLoaded === true
                  ? "Loaded"
                  : health?.modelLoaded === false
                  ? "Not loaded"
                  : "Unknown"}

              </span>

            </p>


            <p className="text-slate-400">

              Health check time:{" "}

              <span className="text-slate-200">
                {health?.responseTimeMs ?? "N/A"} ms
              </span>

            </p>


            {health?.checkedAt && (

              <p className="text-xs text-slate-500">

                Last checked:{" "}

                {new Date(
                  health.checkedAt
                ).toLocaleTimeString()}

              </p>

            )}

          </div>

        </>

      )}


      <div className="border-t border-slate-800 mt-4 pt-3">

        <p className="text-xs text-slate-500">
          Auto-refresh every 10 seconds
        </p>

      </div>

    </div>

  );

}
