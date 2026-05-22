import { FormEvent, useState } from "react"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { Link } from "react-router-dom"
import { targetsApi } from "../api"
import type { Target } from "../types"

const page = { padding: 24, maxWidth: 1100 }
const card = { border: "1px solid #30363d", borderRadius: 8, padding: 16, marginBottom: 12 }
const input = {
  background: "#010409",
  color: "#e6edf3",
  border: "1px solid #30363d",
  borderRadius: 6,
  padding: "8px 10px",
}
const button = {
  background: "#238636",
  color: "white",
  border: 0,
  borderRadius: 6,
  padding: "8px 12px",
  cursor: "pointer",
}

export function Dashboard() {
  const queryClient = useQueryClient()
  const [name, setName] = useState("")
  const [domains, setDomains] = useState("")
  const { data = [] } = useQuery<Target[]>({ queryKey: ["targets"], queryFn: targetsApi.list })
  const create = useMutation({
    mutationFn: targetsApi.create,
    onSuccess: () => {
      setName("")
      setDomains("")
      queryClient.invalidateQueries({ queryKey: ["targets"] })
    },
  })

  function submit(event: FormEvent) {
    event.preventDefault()
    create.mutate({
      name,
      root_domains: domains.split(",").map((item) => item.trim()).filter(Boolean),
    })
  }

  return (
    <main style={page}>
      <form onSubmit={submit} style={{ ...card, display: "flex", gap: 10, flexWrap: "wrap" }}>
        <input
          style={input}
          value={name}
          onChange={(event) => setName(event.target.value)}
          placeholder="Target name"
          required
        />
        <input
          style={{ ...input, minWidth: 300 }}
          value={domains}
          onChange={(event) => setDomains(event.target.value)}
          placeholder="example.com, example.org"
          required
        />
        <button style={button} type="submit" disabled={create.isPending}>
          Add Target
        </button>
      </form>

      {data.map((target) => (
        <Link
          key={target.id}
          to={`/targets/${target.id}`}
          style={{ ...card, display: "block", color: "inherit", textDecoration: "none" }}
        >
          <div style={{ display: "flex", justifyContent: "space-between", gap: 16 }}>
            <strong>{target.name}</strong>
            <span style={{ color: "#8b949e" }}>{target.status}</span>
          </div>
          <div style={{ color: "#8b949e", marginTop: 8 }}>
            {target.root_domains.join(", ")} · {target.asset_count} assets ·{" "}
            {target.open_finding_count} open findings
          </div>
        </Link>
      ))}
    </main>
  )
}
