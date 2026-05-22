import { useQuery } from "@tanstack/react-query"
import { healthApi } from "../api"

export function HealthPage() {
  const { data } = useQuery({
    queryKey: ["health"],
    queryFn: healthApi.get,
    refetchInterval: 30_000,
  })

  if (!data) return <div style={{ padding: 32, color: "#8b949e" }}>Checking capabilities...</div>

  return (
    <main style={{ padding: 32, maxWidth: 760 }}>
      <h1>
        System Health{" "}
        <span style={{ color: data.status === "healthy" ? "#3fb950" : "#d29922" }}>
          {data.status}
        </span>
      </h1>
      <div>
        {Object.entries(data.capabilities).map(([name, info]: [string, any]) => (
          <div key={name} style={{ display: "flex", gap: 12, padding: "4px 0" }}>
            <span style={{ color: info.available ? "#3fb950" : "#8b949e" }}>
              {info.available ? "ok" : "--"}
            </span>
            <span style={{ minWidth: 180 }}>{name}</span>
            <span style={{ color: "#8b949e" }}>{info.reason}</span>
          </div>
        ))}
      </div>
    </main>
  )
}
