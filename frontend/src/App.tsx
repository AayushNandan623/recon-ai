import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { BrowserRouter, NavLink, Route, Routes } from "react-router-dom"
import { Dashboard } from "./pages/Dashboard"
import { HealthPage } from "./pages/HealthPage"
import { TargetDetail } from "./pages/TargetDetail"

const queryClient = new QueryClient({
  defaultOptions: { queries: { staleTime: 30_000, retry: 1 } },
})

const shell = {
  minHeight: "100vh",
  background: "#0d1117",
  color: "#e6edf3",
  fontFamily: "ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace",
}

const nav = {
  borderBottom: "1px solid #30363d",
  padding: "12px 24px",
  display: "flex",
  gap: 24,
  alignItems: "center",
}

export default function App() {
  return (
    <QueryClientProvider client={queryClient}>
      <BrowserRouter>
        <div style={shell}>
          <nav style={nav}>
            <strong style={{ color: "#3fb950" }}>ReconAI</strong>
            <NavLink to="/" style={({ isActive }) => ({ color: isActive ? "#fff" : "#8b949e" })}>
              Targets
            </NavLink>
            <NavLink
              to="/health"
              style={({ isActive }) => ({ color: isActive ? "#fff" : "#8b949e" })}
            >
              System
            </NavLink>
          </nav>
          <Routes>
            <Route path="/" element={<Dashboard />} />
            <Route path="/targets/:id" element={<TargetDetail />} />
            <Route path="/health" element={<HealthPage />} />
          </Routes>
        </div>
      </BrowserRouter>
    </QueryClientProvider>
  )
}
