export type Target = {
  id: number
  name: string
  root_domains: string[]
  status: string
  asset_count: number
  alive_count: number
  finding_count: number
  open_finding_count: number
  last_scanned_at?: string | null
}

export type Asset = {
  id: number
  value: string
  is_alive: boolean
  is_new: boolean
  dns_resolves: boolean
  cname: string
  http_status?: number | null
  https_status?: number | null
  http_title: string
  https_title: string
  cloud_provider: string
  tags: string[]
  sources: string[]
  interest_score: number
  is_takeover_candidate: boolean
  takeover_service: string
  takeover_confidence: string
}

export type Finding = {
  id: number
  finding_type: string
  title: string
  severity: string
  confidence: string
  asset_value: string
  status: string
  is_new: boolean
  ai_priority_score?: number | null
}

export type ScanPhase = {
  id: number
  phase_name: string
  status: string
  error_message?: string | null
  result_summary?: Record<string, unknown> | null
}
