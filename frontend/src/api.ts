import axios from "axios"

const BASE = import.meta.env.VITE_API_URL ?? "http://localhost:8000"

export const api = axios.create({
  baseURL: BASE,
  headers: { "Content-Type": "application/json" },
})

export const targetsApi = {
  list: () => api.get("/api/v1/targets").then((r) => r.data),
  create: (body: object) => api.post("/api/v1/targets", body).then((r) => r.data),
  get: (id: number) => api.get(`/api/v1/targets/${id}`).then((r) => r.data),
  update: (id: number, body: object) =>
    api.patch(`/api/v1/targets/${id}`, body).then((r) => r.data),
  delete: (id: number) => api.delete(`/api/v1/targets/${id}`),
}

export const scansApi = {
  trigger: (targetId: number) => api.post(`/api/v1/targets/${targetId}/scan`).then((r) => r.data),
  list: (targetId: number) => api.get(`/api/v1/targets/${targetId}/scans`).then((r) => r.data),
  get: (id: number) => api.get(`/api/v1/scans/${id}`).then((r) => r.data),
  cancel: (id: number) => api.delete(`/api/v1/scans/${id}`).then((r) => r.data),
  sseUrl: (id: number) => `${BASE}/api/v1/scans/${id}/stream`,
}

export const assetsApi = {
  list: (targetId: number, params: Record<string, unknown> = {}) =>
    api.get(`/api/v1/targets/${targetId}/assets`, { params }).then((r) => r.data),
}

export const findingsApi = {
  list: (targetId: number, params: Record<string, unknown> = {}) =>
    api.get(`/api/v1/targets/${targetId}/findings`, { params }).then((r) => r.data),
}

export const healthApi = {
  get: () => api.get("/api/v1/health").then((r) => r.data),
}
