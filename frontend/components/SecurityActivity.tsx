
"use client";

import { useEffect, useState, useCallback } from "react";
import {
  Activity,
  ShieldCheck,
  ShieldAlert,
  ShieldX,
  Globe,
  RefreshCw,
  AlertTriangle,
  Brain,
  LoaderCircle
} from "lucide-react";

type LoginEvent = {
  _id: string;
  ipAddress: string;
  userAgent: string;
  status: string;
  failedAttempts: number;
  riskScore: number | null;
  riskLevel: string;
  createdAt: string;
  isAnomaly?: boolean | null;
  impossibleTravel?: boolean;
  distanceKm?: number | null;
  travelSpeedKmh?: number | null;
  recommendation?: string;
  location?: {
    country: string | null;
    region: string | null;
    city: string | null;
    available: boolean;
  };
};

type SecurityData = {
  statistics: {
    total: number;
    successful: number;
    failed: number;
    blocked: number;
    impossibleTravel: number;
  };
  riskDistribution: {
    low: number;
    medium: number;
    high: number;
    unassessed: number;
  };
  events: LoginEvent[];
};

const API = "";

function riskColor(level: string) {
  switch (level) {
    case "LOW":
      return "bg-green-950 text-green-400";
    case "MEDIUM":
      return "bg-yellow-950 text-yellow-400";
    case "HIGH":
      return "bg-red-950 text-red-400";
    default:
      return "bg-slate-800 text-slate-400";
  }
}

function statusColor(status: string) {
  switch (status) {
    case "SUCCESS":
      return "text-green-400";
    case "FAILED":
      return "text-yellow-400";
    case "BLOCKED":
      return "text-red-400";
    default:
      return "text-slate-400";
  }
}

export default function SecurityActivity() {

  const [data, setData] = useState<SecurityData | null>(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(true);
  const [filter, setFilter] = useState("ALL");
  const [riskFilter, setRiskFilter] = useState("ALL");
  const [lastUpdated, setLastUpdated] = useState("");

  const fetchEvents = useCallback(async (
    signal?: AbortSignal
  ) => {

    setLoading(true);

    try {

      const response = await fetch(
        `${API}/api/security/events`,
        {
          credentials: "include",
          cache: "no-store",
          signal
        }
      );

      if (!response.ok) {

        throw new Error(
          response.status === 401
            ? "Session expired. Please log in again."
            : "Unable to load security events."
        );

      }

      const result: SecurityData = await response.json();

      if (!signal?.aborted) {
        setData(result);
        setError("");
        setLastUpdated(new Date().toLocaleTimeString());
      }

    } catch (err) {

      if (!signal?.aborted) {
        setData(null);
        setError(
          err instanceof Error
            ? err.message
            : "Connection failed."
        );
      }

    } finally {

      if (!signal?.aborted) {
        setLoading(false);
      }

    }

  }, []);


  useEffect(() => {

    const controller = new AbortController();

    void fetchEvents(controller.signal);

    const interval = setInterval(() => {
      void fetchEvents(controller.signal);
    }, 10000);

    return () => {
      controller.abort();
      clearInterval(interval);
    };

  }, [fetchEvents]);


  if (error) {

    return (
      <div className="mt-6 space-y-4">

        <p role="alert" className="text-red-400">
          {error}
        </p>

        <button
          onClick={() => void fetchEvents()}
          className="bg-blue-600 px-4 py-2 rounded-lg"
        >
          Retry
        </button>

      </div>
    );

  }


  if (!data) {

    return (
      <div className="flex items-center gap-3 mt-6 text-slate-400">
        <LoaderCircle className="animate-spin" size={20} />
        Loading security activity...
      </div>
    );

  }


  const cards = [

    {
      title: "Total Attempts",
      value: data.statistics.total,
      color: "text-blue-400",
      icon: Activity
    },

    {
      title: "Successful",
      value: data.statistics.successful,
      color: "text-green-400",
      icon: ShieldCheck
    },

    {
      title: "Failed",
      value: data.statistics.failed,
      color: "text-yellow-400",
      icon: ShieldAlert
    },

    {
      title: "Blocked",
      value: data.statistics.blocked,
      color: "text-red-400",
      icon: ShieldX
    }

  ];


  const distribution = data.riskDistribution;

  const riskItems = [

    {
      name: "Low Risk",
      value: distribution.low,
      color: "#22c55e"
    },

    {
      name: "Medium Risk",
      value: distribution.medium,
      color: "#eab308"
    },

    {
      name: "High Risk",
      value: distribution.high,
      color: "#ef4444"
    },

    {
      name: "Unassessed",
      value: distribution.unassessed,
      color: "#64748b"
    }

  ];


  const riskTotal = riskItems.reduce(
    (sum, item) => sum + item.value,
    0
  );

  let offset = 0;

  const chartSegments = riskItems.map((item) => {

    const start = offset;

    offset += riskTotal
      ? (item.value / riskTotal) * 100
      : 0;

    return `${item.color} ${start}% ${offset}%`;

  });


  const chartBackground = riskTotal
    ? `conic-gradient(${chartSegments.join(", ")})`
    : "#334155";


  const filteredEvents = data.events.filter((event) => {

    const statusMatches =
      filter === "ALL" || event.status === filter;

    const riskMatches =
      riskFilter === "ALL" ||
      (event.riskLevel || "UNASSESSED") === riskFilter;

    return statusMatches && riskMatches;

  });


  return (

    <div className="space-y-6 mt-8">

      {/* Refresh controls */}

      <div className="flex flex-wrap items-center justify-between gap-4">

        <p className="text-sm text-slate-400">
          Auto-refresh: 10 seconds
          {lastUpdated && ` | Updated: ${lastUpdated}`}
        </p>

        <button
          onClick={() => void fetchEvents()}
          disabled={loading}
          className="flex items-center gap-2 bg-slate-800 hover:bg-slate-700 disabled:opacity-50 px-4 py-2 rounded-lg text-sm"
        >

          <RefreshCw
            size={16}
            className={loading ? "animate-spin" : ""}
          />

          Refresh

        </button>

      </div>


      {/* Statistics cards */}

      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">

        {cards.map((card) => {

          const Icon = card.icon;

          return (

            <div
              key={card.title}
              className="bg-slate-950 border border-slate-800 rounded-xl p-5"
            >

              <Icon className={card.color} size={24} />

              <p className="text-slate-400 mt-3">
                {card.title}
              </p>

              <p className={`text-3xl font-bold mt-2 ${card.color}`}>
                {card.value}
              </p>

            </div>

          );

        })}

      </div>


      {/* Risk distribution and travel monitoring */}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">


        {/* AI risk chart */}

        <div className="bg-slate-950 border border-slate-800 rounded-xl p-6">

          <div className="flex items-center gap-3 mb-6">

            <Brain className="text-purple-400" />

            <h3 className="text-lg font-semibold">
              AI Risk Distribution
            </h3>

          </div>

          <div className="flex flex-wrap items-center justify-center gap-8">

            <div
              role="img"
              aria-label="Risk distribution chart"
              className="w-40 h-40 rounded-full flex items-center justify-center"
              style={{ background: chartBackground }}
            >

              <div className="w-28 h-28 rounded-full bg-slate-950 flex flex-col items-center justify-center">

                <span className="text-3xl font-bold">
                  {riskTotal}
                </span>

                <span className="text-xs text-slate-400">
                  Events
                </span>

              </div>

            </div>


            <div className="flex-1 min-w-40 space-y-4">

              {riskItems.map((item) => (

                <div
                  key={item.name}
                  className="flex items-center justify-between gap-4"
                >

                  <div className="flex items-center gap-2">

                    <span
                      className="w-3 h-3 rounded-full"
                      style={{ background: item.color }}
                    />

                    <span className="text-sm text-slate-300">
                      {item.name}
                    </span>

                  </div>

                  <span className="font-semibold">
                    {item.value}
                  </span>

                </div>

              ))}

            </div>

          </div>

        </div>


        {/* Impossible travel */}

        <div className="bg-slate-950 border border-slate-800 rounded-xl p-6">

          <div className="flex items-center gap-3">

            <Globe className="text-blue-400" />

            <h3 className="text-lg font-semibold">
              Impossible Travel Detection
            </h3>

          </div>

          <p className={`text-5xl font-bold mt-8 ${
            data.statistics.impossibleTravel > 0
              ? "text-red-400"
              : "text-green-400"
          }`}>

            {data.statistics.impossibleTravel}

          </p>

          <p className="text-slate-400 mt-3">
            Impossible travel events recorded
          </p>


          {data.statistics.impossibleTravel > 0 ? (

            <div className="flex items-center gap-2 bg-red-950 text-red-400 rounded-lg p-3 mt-5">

              <AlertTriangle size={18} />

              Suspicious travel activity detected.

            </div>

          ) : (

            <div className="flex items-center gap-2 bg-slate-900 text-green-400 rounded-lg p-3 mt-5">

              <ShieldCheck size={18} />

              No impossible travel alerts recorded.

            </div>

          )}

          <p className="text-xs text-slate-500 mt-4">
            IP-based locations are approximate.
            Local or unknown IP addresses may not be assessable.
          </p>

        </div>

      </div>


      {/* Security event filters */}

      <div className="bg-slate-950 border border-slate-800 rounded-xl p-6">

        <div className="flex flex-wrap items-center justify-between gap-4 mb-6">

          <h3 className="text-xl font-semibold">
            Recent Security Events
          </h3>

          <div className="flex flex-wrap gap-3">

            <select
              aria-label="Filter by login status"
              value={filter}
              onChange={(e) => setFilter(e.target.value)}
              className="bg-slate-900 border border-slate-700 rounded-lg px-3 py-2 text-sm"
            >

              <option value="ALL">All Statuses</option>
              <option value="SUCCESS">Successful</option>
              <option value="FAILED">Failed</option>
              <option value="BLOCKED">Blocked</option>

            </select>


            <select
              aria-label="Filter by risk level"
              value={riskFilter}
              onChange={(e) => setRiskFilter(e.target.value)}
              className="bg-slate-900 border border-slate-700 rounded-lg px-3 py-2 text-sm"
            >

              <option value="ALL">All Risk Levels</option>
              <option value="LOW">Low Risk</option>
              <option value="MEDIUM">Medium Risk</option>
              <option value="HIGH">High Risk</option>
              <option value="UNASSESSED">Unassessed</option>

            </select>

          </div>

        </div>


        <p className="text-xs text-slate-400 mb-4">
          Showing {filteredEvents.length} of {data.events.length}
          {" "}recent events
        </p>


        {/* Event table */}

        <div className="overflow-x-auto">

          <table className="w-full text-left text-sm">

            <thead className="text-slate-400">

              <tr>

                <th className="p-3">Time</th>
                <th className="p-3">IP Address</th>
                <th className="p-3">Location</th>
                <th className="p-3">Status</th>
                <th className="p-3">Failed Attempts</th>
                <th className="p-3">Risk Score</th>
                <th className="p-3">Risk Level</th>
                <th className="p-3">Travel Alert</th>

              </tr>

            </thead>


            <tbody>

              {filteredEvents.map((event) => (

                <tr
                  key={event._id}
                  className="border-t border-slate-800 hover:bg-slate-900"
                >

                  <td className="p-3 whitespace-nowrap">
                    {new Date(event.createdAt).toLocaleString()}
                  </td>


                  <td className="p-3 font-mono text-xs">
                    {event.ipAddress}
                  </td>


                  <td className="p-3 whitespace-nowrap">

                    {event.location?.available
                      ? [
                          event.location.city,
                          event.location.country
                        ].filter(Boolean).join(", ") || "Unknown"
                      : "Unknown"}

                  </td>


                  <td className={`p-3 font-semibold ${statusColor(event.status)}`}>

                    {event.status}

                  </td>


                  <td className="p-3">

                    {event.failedAttempts}

                  </td>


                  <td className="p-3">

                    {typeof event.riskScore === "number"
                      ? event.riskScore.toFixed(2)
                      : "N/A"}

                  </td>


                  <td className="p-3">

                    <span className={`px-3 py-1 rounded-full text-xs font-semibold ${riskColor(event.riskLevel)}`}>

                      {event.riskLevel || "UNASSESSED"}

                    </span>

                  </td>


                  <td className="p-3">

                    {event.impossibleTravel ? (

                      <div className="text-red-400">

                        <span className="flex items-center gap-1">

                          <AlertTriangle size={15} />

                          Detected

                        </span>

                        {typeof event.travelSpeedKmh === "number" && (

                          <p className="text-xs mt-1">

                            {event.travelSpeedKmh.toFixed(0)} km/h

                          </p>

                        )}

                      </div>

                    ) : (

                      <span className="text-slate-500">
                        No alert
                      </span>

                    )}

                  </td>

                </tr>

              ))}

            </tbody>

          </table>

        </div>


        {filteredEvents.length === 0 && (

          <p className="text-slate-400 text-center py-8">

            No matching security events found.

          </p>

        )}

      </div>

    </div>

  );

}

