import { useAuthStore } from '@/lib/auth'

interface HealthResponse {
  status: string
  background_tasks_running: number
}

interface ScanRequest {
  target: string
  options?: string
}

interface BackgroundTask {
  task_id: string
  task_name: string
  status: string
  progress: number
  progress_message: string
  created_at: string
  started_at?: string
  completed_at?: string
  error?: string
}

interface CveAttackRequest {
  cve_id: string
  target_ip: string
  target_port: number
  cvss_score: number
  module?: string
}

interface CveAttackResponse {
  task_id: string
  message: string
  status: string
}

interface LoginResponse {
  access_token: string
  token_type: string
  user_id: string
  username: string
  role: string
}

interface UserInfo {
  user_id: string
  username: string
  role: string
}

interface ScanHistoryResponse {
  scans: ScanRecord[]
  total: number
}

interface ScanRecord {
  id: string
  task_id: string
  task_name: string
  scan_type: string
  target: string
  options?: string
  status: string
  result_json?: unknown
  error?: string
  started_at?: string
  completed_at?: string
}

interface HostsResponse {
  hosts: DiscoveredHostAPI[]
  total: number
}

interface DiscoveredHostAPI {
  id: string
  ip: string
  mac?: string
  vendor?: string
  hostname?: string
  website?: string
  os?: string
  first_seen?: string
  last_seen?: string
  ports: PortAPI[]
}

interface PortAPI {
  id: string
  port: number
  state: string
  service?: string
  endpoints?: Array<{ path: string; description: string }>
  vulnerabilities: VulnerabilityAPI[]
}

interface VulnerabilityAPI {
  id: string
  cve_id: string
  score?: number
  url?: string
  is_exploit: boolean
  msf_module?: string | null
}

interface VMInfo {
  vm_id: string
  name: string
  description: string
  status: string
  ip_address: string | null
  ports: string[]
  container_name: string
  category: string
  image: string | null
  access_url: string | null
}

interface VMListResponse {
  vms: VMInfo[]
  total_running: number
}

interface VMActionResponse {
  vm_id: string
  status: string
  message: string
  ip_address: string | null
}

interface VMCreateRequest {
  name: string
  base_image: string
  services: string[]
  ports: number[]
  vulnerabilities: string[]
}

interface VMCreateResponse {
  vm_id: string
  status: string
  message: string
  docker_config: string
  ip_address: string | null
}

interface CMDSubmitResponse {
  task_id: string
  status: string
}

export interface CMDTaskStatus {
  task_id: string
  status: string  // 'running' | 'done' | 'error'
  command?: string
  output?: string
  exit_code?: number
  execution_time?: number
}

interface VMImportResult {
  service_name: string
  vm_id: string
  status: string
  message: string
}

interface VMImportResponse {
  imported: number
  failed: number
  results: VMImportResult[]
}

interface VMDeleteResponse {
  vm_id: string
  status: string
  message: string
}

interface SafetySettings {
  localhost_protection: boolean
}

interface ToolParam {
  name: string
  default: string
  description: string
  required: boolean
}

interface ToolInfo {
  name: string
  description: string
  category: string
  params: ToolParam[]
}

interface ToolListResponse {
  tools: ToolInfo[]
  total: number
}

interface ToolExecuteResponse {
  task_id: string
  message: string
  status: string
}

interface MCPStatusResponse {
  healthy: boolean
  url: string
  tool_count: number
  message: string
}

class ApiClient {
  private baseUrl = ''

  private getAuthHeader(): Record<string, string> {
    const token = useAuthStore.getState().token
    if (token) return { 'Authorization': `Bearer ${token}` }
    return {}
  }

  private async request<T>(endpoint: string, options: RequestInit = {}): Promise<T> {
    const url = `${this.baseUrl}${endpoint}`
    const response = await fetch(url, {
      ...options,
      headers: {
        'Content-Type': 'application/json',
        ...this.getAuthHeader(),
        ...options.headers,
      },
    })

    if (response.status === 401) {
      useAuthStore.getState().logout()
      if (typeof window !== 'undefined') window.location.href = '/login'
      throw new Error('Session expired')
    }

    if (!response.ok) {
      const error = await response.json().catch(() => ({ detail: 'Unknown error' }))
      throw new Error(error.detail || `HTTP error ${response.status}`)
    }

    return response.json()
  }

  // Auth endpoints
  async login(username: string, password: string): Promise<LoginResponse> {
    const url = `${this.baseUrl}/api/auth/login`
    const response = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username, password }),
    })
    if (!response.ok) {
      const error = await response.json().catch(() => ({ detail: 'Login failed' }))
      throw new Error(error.detail || 'Login failed')
    }
    return response.json()
  }

  async getMe(): Promise<UserInfo> {
    return this.request<UserInfo>('/api/auth/me')
  }

  // Health endpoints
  async getHealth(): Promise<HealthResponse> {
    return this.request<HealthResponse>('/api/health')
  }

  async getDetailedHealth(): Promise<Record<string, unknown>> {
    return this.request('/api/health/detailed')
  }

  // Scan endpoints
  async getKaliStatus(): Promise<{ ready: boolean; message: string }> {
    return this.request('/api/scan/kali-status')
  }

  async startArpScan(subnet?: string): Promise<BackgroundTask> {
    const url = subnet ? `/api/scan/arp?subnet=${encodeURIComponent(subnet)}` : '/api/scan/arp'
    return this.request<BackgroundTask>(url, { method: 'POST' })
  }

  async startNmapScan(request: ScanRequest): Promise<BackgroundTask> {
    return this.request<BackgroundTask>('/api/scan/nmap', {
      method: 'POST',
      body: JSON.stringify(request),
    })
  }

  async startVulnerabilityScan(request: ScanRequest): Promise<BackgroundTask> {
    return this.request<BackgroundTask>('/api/scan/vulnerability', {
      method: 'POST',
      body: JSON.stringify(request),
    })
  }

  async listTasks(status?: string): Promise<BackgroundTask[]> {
    const query = status ? `?status=${status}` : ''
    return this.request<BackgroundTask[]>(`/api/scan/tasks${query}`)
  }

  async getTaskResult(taskId: string) {
    return this.request(`/api/scan/tasks/${taskId}`)
  }

  async cancelTask(taskId: string) {
    return this.request(`/api/scan/tasks/${taskId}`, { method: 'DELETE' })
  }

  async getNotifications(unseenOnly: boolean = false) {
    const query = unseenOnly ? '?unseen_only=true' : ''
    return this.request(`/api/scan/notifications${query}`)
  }

  async markNotificationSeen(taskId: string) {
    return this.request(`/api/scan/notifications/${taskId}/seen`, { method: 'POST' })
  }

  async markAllNotificationsSeen() {
    return this.request('/api/scan/notifications/seen-all', { method: 'POST' })
  }

  async startCveAttack(request: CveAttackRequest): Promise<CveAttackResponse> {
    return this.request<CveAttackResponse>('/api/scan/cve-attack', {
      method: 'POST',
      body: JSON.stringify(request),
    })
  }

  async checkMsfBulk(cveIds: string[]): Promise<{ results: Record<string, string | null> }> {
    return this.request<{ results: Record<string, string | null> }>('/api/scan/check-msf-bulk', {
      method: 'POST',
      body: JSON.stringify({ cve_ids: cveIds }),
    })
  }

  async getScanHistory(): Promise<ScanHistoryResponse> {
    return this.request<ScanHistoryResponse>('/api/scan/history')
  }

  async getDiscoveredHosts(): Promise<HostsResponse> {
    return this.request<HostsResponse>('/api/scan/hosts')
  }

  async deleteScan(scanId: string) {
    return this.request(`/api/scan/history/${scanId}`, { method: 'DELETE' })
  }

  async deleteAllScans() {
    return this.request('/api/scan/history', { method: 'DELETE' })
  }

  async deleteAllHosts() {
    return this.request('/api/scan/hosts', { method: 'DELETE' })
  }

  // Training VM endpoints
  async listVMs(): Promise<VMListResponse> {
    return this.request<VMListResponse>('/api/vms/list')
  }

  async startVM(vmId: string): Promise<VMActionResponse> {
    return this.request<VMActionResponse>(`/api/vms/${vmId}/start`, { method: 'POST' })
  }

  async stopVM(vmId: string): Promise<VMActionResponse> {
    return this.request<VMActionResponse>(`/api/vms/${vmId}/stop`, { method: 'POST' })
  }

  async createVM(request: VMCreateRequest): Promise<VMCreateResponse> {
    return this.request<VMCreateResponse>('/api/vms/create', {
      method: 'POST',
      body: JSON.stringify(request),
    })
  }

  async executeCommand(command: string): Promise<CMDSubmitResponse> {
    return this.request<CMDSubmitResponse>('/api/vms/cmd', {
      method: 'POST',
      body: JSON.stringify({ command }),
    })
  }

  async getCmdResult(taskId: string): Promise<CMDTaskStatus> {
    return this.request<CMDTaskStatus>(`/api/vms/cmd/result/${taskId}`)
  }

  async importCompose(compose_content: string): Promise<VMImportResponse> {
    return this.request<VMImportResponse>('/api/vms/import', {
      method: 'POST',
      body: JSON.stringify({ compose_content }),
    })
  }

  async deleteVM(vmId: string): Promise<VMDeleteResponse> {
    return this.request<VMDeleteResponse>(`/api/vms/${vmId}`, { method: 'DELETE' })
  }

  // Safety settings
  async getSafety(): Promise<SafetySettings> {
    return this.request<SafetySettings>('/api/settings/safety')
  }

  async setSafety(localhost_protection: boolean): Promise<SafetySettings> {
    return this.request<SafetySettings>('/api/settings/safety', {
      method: 'POST',
      body: JSON.stringify({ localhost_protection }),
    })
  }

  // Tools
  async getTools(): Promise<ToolListResponse> {
    return this.request<ToolListResponse>('/api/tools/list')
  }

  async executeTool(tool_name: string, params: Record<string, string>): Promise<ToolExecuteResponse> {
    return this.request<ToolExecuteResponse>('/api/tools/execute', {
      method: 'POST',
      body: JSON.stringify({ tool_name, params }),
    })
  }

  async getMCPStatus(): Promise<MCPStatusResponse> {
    return this.request<MCPStatusResponse>('/api/tools/mcp-status')
  }

  async msfExec(sessionName: string, command: string): Promise<{ output: string; session_name: string }> {
    return this.request('/api/scan/msf-exec', {
      method: 'POST',
      body: JSON.stringify({ session_name: sessionName, command }),
    })
  }

  async killMsfSession(sessionName: string): Promise<void> {
    return this.request(`/api/scan/msf-session/${sessionName}`, { method: 'DELETE' })
  }
}

export const api = new ApiClient()
export type {
  HealthResponse,
  ScanRequest,
  BackgroundTask,
  CveAttackRequest,
  CveAttackResponse,
  LoginResponse,
  UserInfo,
  ScanHistoryResponse,
  ScanRecord,
  HostsResponse,
  DiscoveredHostAPI,
  PortAPI,
  VulnerabilityAPI,
  VMInfo,
  VMListResponse,
  VMActionResponse,
  VMCreateRequest,
  VMCreateResponse,
  VMImportResponse,
  VMDeleteResponse,
  SafetySettings,
  ToolParam,
  ToolInfo,
  ToolListResponse,
  ToolExecuteResponse,
  MCPStatusResponse,
}
