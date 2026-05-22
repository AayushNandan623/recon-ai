import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { useParams } from "react-router-dom"
import { assetsApi, findingsApi, scansApi, targetsApi } from "../api"
import type { Asset, Finding, ScanPhase, Target } from "../types"

const section = { padding: 24, maxWidth: 1200 }
const panel = { border: "1px solid #30363d", borderRadius: 8, padding: 16, marginBottom: 16 }
const button = {
  background: "#238636",
  color: "white",
  border: 0,
  borderRadius: 6,
  padding: "8px 12px",
  cursor: "pointer",
}

export function TargetDetail() {
  const id = Number(useParams().id)
  const queryClient = useQueryClient()
  const { data: target } = useQuery<Target>({ queryKey: ["target", id], queryFn: () => targetsApi.get(id) })
  const { data: assets } = useQuery<{ items: Asset[] }>({
    queryKey: ["assets", id],
    queryFn: () => assetsApi.list(id, { limit: 50 }),
  })
  const { data: findings } = useQuery<{ items: Finding[] }>({
    queryKey: ["findings", id],
    queryFn: () => findingsApi.list(id, { limit: 20 }),
  })
  const { data: scans = [] } = useQuery<any[]>({
    queryKey: ["scans", id],
    queryFn: () => scansApi.list(id),
  })
  const latestScan = scans[0]
  const { data: scanDetail } = useQuery<{ phases: ScanPhase[] }>({
    queryKey: ["scan", latestScan?.id],
    queryFn: () => scansApi.get(latestScan.id),
    enabled: Boolean(latestScan?.id),
    refetchInterval: latestScan?.status === "running" || latestScan?.status === "queued" ? 3000 : false,
  })
  const trigger = useMutation({
    mutationFn: () => scansApi.trigger(id),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["scans", id] })
      queryClient.invalidateQueries({ queryKey: ["target", id] })
    },
  })

  if (!target) return <main style={section}>Loading target...</main>

  return (
    <main style={section}>
      <div style={panel}>
        <div style={{ display: "flex", justifyContent: "space-between", gap: 16 }}>
          <div>
            <h1 style={{ marginTop: 0 }}>{target.name}</h1>
            <div style={{ color: "#8b949e" }}>{target.root_domains.join(", ")}</div>
          </div>
          <button style={button} onClick={() => trigger.mutate()} disabled={trigger.isPending}>
            Start Scan
          </button>
        </div>
        <div style={{ color: "#8b949e", marginTop: 12 }}>
          {target.asset_count} assets · {target.alive_count} alive · {target.open_finding_count} open findings
        </div>
      </div>

      {latestScan && (
        <div style={panel}>
          <strong>Latest scan: {latestScan.status}</strong>
          <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginTop: 12 }}>
            {(scanDetail?.phases ?? []).map((phase) => (
              <span key={phase.id} style={{ color: phase.status === "failed" ? "#f85149" : "#8b949e" }}>
                {phase.phase_name}:{phase.status}
              </span>
            ))}
          </div>
        </div>
      )}

      <div style={panel}>
        <h2>Findings</h2>
        {(findings?.items ?? []).map((finding) => (
          <div key={finding.id} style={{ padding: "8px 0", borderTop: "1px solid #30363d" }}>
            <strong>{finding.severity.toUpperCase()}</strong> {finding.title}
            <div style={{ color: "#8b949e" }}>{finding.asset_value}</div>
          </div>
        ))}
      </div>

      <div style={panel}>
        <h2>Assets</h2>
        {(assets?.items ?? []).map((asset) => (
          <div key={asset.id} style={{ padding: "8px 0", borderTop: "1px solid #30363d" }}>
            <strong>{asset.value}</strong> <span style={{ color: "#8b949e" }}>score {asset.interest_score}</span>
            <div style={{ color: "#8b949e" }}>
              {asset.cname || "no cname"} · {asset.tags.join(", ")}
            </div>
          </div>
        ))}
      </div>
    </main>
  )
}
