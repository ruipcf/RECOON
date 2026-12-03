import { create } from 'zustand'
import { persist } from 'zustand/middleware'

const makeId = () => Math.random().toString(36).slice(2, 9)

// App navigation state
type SidebarTab = 'status' | 'scan' | 'vms' | 'tasks' | 'settings'

interface AppState {
  activeTab: SidebarTab
  showScanResults: boolean
  setActiveTab: (tab: SidebarTab) => void
  setShowScanResults: (show: boolean) => void
}

export const useAppStore = create<AppState>((set) => ({
  activeTab: 'scan',
  showScanResults: false,
  setActiveTab: (tab) => set({ activeTab: tab }),
  setShowScanResults: (show) => set({ showScanResults: show }),
}))

// Scan state — supports multiple concurrent scans
interface ScanState {
  target: string
  scanType: string
  activeTaskIds: string[]
  setTarget: (target: string) => void
  setScanType: (type: string) => void
  addTaskId: (id: string) => void
  removeTaskId: (id: string) => void
}

export const useScanStore = create<ScanState>((set) => ({
  target: '',
  scanType: 'quick',
  activeTaskIds: [],
  setTarget: (target) => set({ target }),
  setScanType: (type) => set({ scanType: type }),
  addTaskId: (id) => set((state) => ({
    activeTaskIds: state.activeTaskIds.includes(id) ? state.activeTaskIds : [...state.activeTaskIds, id],
  })),
  removeTaskId: (id) => set((state) => ({
    activeTaskIds: state.activeTaskIds.filter((t) => t !== id),
  })),
}))

// Notifications store
export interface Notification {
  task_id: string
  task_name: string
  status: string
  summary: string
  timestamp: string
  seen: boolean
}

interface NotificationState {
  notifications: Notification[]
  addNotification: (notification: Notification) => void
  markSeen: (taskId: string) => void
  markAllSeen: () => void
  clearNotifications: () => void
}

export const useNotificationStore = create<NotificationState>((set) => ({
  notifications: [],
  addNotification: (notification) =>
    set((state) => ({ notifications: [notification, ...state.notifications].slice(0, 50) })),
  markSeen: (taskId) =>
    set((state) => ({ notifications: state.notifications.map((n) => n.task_id === taskId ? { ...n, seen: true } : n) })),
  markAllSeen: () =>
    set((state) => ({ notifications: state.notifications.map((n) => ({ ...n, seen: true })) })),
  clearNotifications: () => set({ notifications: [] }),
}))

// Vulnerability info from nmap scripts
export interface Vulnerability {
  id: string
  score: number
  url: string
  isExploit: boolean
  msfModule?: string | null  // undefined = not checked, null = no module, string = module path
}

// MSF module lookup cache — shared across all components
interface MsfModuleState {
  msfModuleMap: Record<string, string | null | undefined>
  msfCheckRunning: boolean
  setMsfModules: (results: Record<string, string | null>) => void
  setMsfCheckRunning: (running: boolean) => void
}

export const useMsfModuleStore = create<MsfModuleState>((set) => ({
  msfModuleMap: {},
  msfCheckRunning: false,
  setMsfModules: (results) =>
    set((s) => ({ msfModuleMap: { ...s.msfModuleMap, ...results } })),
  setMsfCheckRunning: (running) => set({ msfCheckRunning: running }),
}))

// Discovered endpoint from http-enum / web scripts
export interface Endpoint {
  path: string
  description: string
}

// Port information with optional vulnerabilities and endpoints
export interface PortInfo {
  port: number
  state: string
  service: string
  vulnerabilities?: Vulnerability[]
  endpoints?: Endpoint[]
}

export interface DiscoveredHost {
  ip: string
  mac?: string
  vendor?: string
  hostname?: string
  website?: string
  ports?: PortInfo[]
  os?: string
  firstSeen: string
  lastSeen: string
  scanIds: string[]
}

export interface ScanRecord {
  id: string
  taskId: string
  taskName: string
  scanType: 'arp' | 'nmap' | 'vulnerability' | 'tool' | 'import'
  target: string
  options?: string
  status: 'completed' | 'failed'
  startedAt: string
  completedAt: string
  hostsFound: number
  rawResult: unknown
}

interface ScanHistoryState {
  scans: ScanRecord[]
  hosts: DiscoveredHost[]
  isExpanded: boolean
  isLoadingData: boolean

  addScan: (scan: ScanRecord) => void
  addOrUpdateHost: (host: Omit<DiscoveredHost, 'firstSeen' | 'lastSeen' | 'scanIds'>, scanId: string) => void
  removeHost: (ip: string) => void
  clearHistory: () => Promise<void>
  removeScan: (scanId: string) => Promise<void>
  setExpanded: (expanded: boolean) => void
  fetchScans: () => Promise<void>
  fetchHosts: () => Promise<void>
  setScans: (scans: ScanRecord[]) => void
  setHosts: (hosts: DiscoveredHost[]) => void
}

export const useScanHistoryStore = create<ScanHistoryState>()(
  (set, get) => ({
    scans: [],
    hosts: [],
    isExpanded: true,
    isLoadingData: false,

    addScan: (scan) =>
      set((state) => ({ scans: [scan, ...state.scans].slice(0, 100) })),

    addOrUpdateHost: (hostData, scanId) =>
      set((state) => {
        const existingIndex = state.hosts.findIndex((h) => h.ip === hostData.ip)
        const now = new Date().toISOString()

        if (existingIndex >= 0) {
          const updated = [...state.hosts]
          const existing = updated[existingIndex]
          let mergedPorts = existing.ports || []

          if (hostData.ports && hostData.ports.length > 0) {
            hostData.ports.forEach((newPort) => {
              const existingPortIndex = mergedPorts.findIndex((p) => p.port === newPort.port)
              if (existingPortIndex >= 0) {
                const existingPort = mergedPorts[existingPortIndex]
                let mergedVulns = existingPort.vulnerabilities || []
                if (newPort.vulnerabilities && newPort.vulnerabilities.length > 0) {
                  newPort.vulnerabilities.forEach((vuln) => {
                    if (!mergedVulns.some((v) => v.id === vuln.id)) mergedVulns = [...mergedVulns, vuln]
                  })
                }
                mergedPorts[existingPortIndex] = {
                  ...existingPort,
                  state: newPort.state,
                  service: newPort.service.length > existingPort.service.length ? newPort.service : existingPort.service,
                  vulnerabilities: mergedVulns.length > 0 ? mergedVulns : existingPort.vulnerabilities,
                  endpoints: (newPort.endpoints && newPort.endpoints.length > 0) ? newPort.endpoints : existingPort.endpoints,
                }
              } else {
                mergedPorts = [...mergedPorts, newPort]
              }
            })
          }

          updated[existingIndex] = {
            ...existing, ...hostData,
            mac: hostData.mac || existing.mac,
            vendor: hostData.vendor || existing.vendor,
            hostname: hostData.hostname || existing.hostname,
            website: hostData.website || existing.website,
            ports: mergedPorts.length > 0 ? mergedPorts : existing.ports,
            os: hostData.os || existing.os,
            lastSeen: now,
            scanIds: Array.from(new Set([...existing.scanIds, scanId])),
          }
          return { hosts: updated }
        } else {
          return { hosts: [...state.hosts, { ...hostData, firstSeen: now, lastSeen: now, scanIds: [scanId] }] }
        }
      }),

    clearHistory: async () => {
      const { api } = await import('@/lib/api')
      try {
        await Promise.all([api.deleteAllScans(), api.deleteAllHosts()])
      } catch (e) {
        console.error('Failed to clear history from API:', e)
      }
      set({ scans: [], hosts: [] })
    },

    removeHost: (ip) => set((state) => ({ hosts: state.hosts.filter((h) => h.ip !== ip) })),

    removeScan: async (scanId) => {
      const { api } = await import('@/lib/api')
      try {
        await api.deleteScan(scanId)
      } catch (e) {
        console.error('Failed to delete scan from API:', e)
      }
      set((state) => ({ scans: state.scans.filter((s) => s.id !== scanId) }))
    },

    setExpanded: (expanded) => set({ isExpanded: expanded }),
    setScans: (scans) => set({ scans }),
    setHosts: (hosts) => set({ hosts }),

    fetchScans: async () => {
      const { api } = await import('@/lib/api')
      try {
        set({ isLoadingData: true })
        const data = await api.getScanHistory()
        const scans: ScanRecord[] = data.scans.map((s) => ({
          id: s.id,
          taskId: s.task_id,
          taskName: s.task_name,
          scanType: (s.scan_type as ScanRecord['scanType']) || 'nmap',
          target: s.target,
          options: s.options,
          status: (s.status as 'completed' | 'failed') || 'completed',
          startedAt: s.started_at || '',
          completedAt: s.completed_at || '',
          hostsFound: 0,
          rawResult: s.result_json,
        }))
        set({ scans })
      } catch (e) {
        console.error('Failed to fetch scan history:', e)
      } finally {
        set({ isLoadingData: false })
      }
    },

    fetchHosts: async () => {
      const { api } = await import('@/lib/api')
      try {
        const data = await api.getDiscoveredHosts()
        const dbHosts: DiscoveredHost[] = data.hosts.map((h) => ({
          ip: h.ip, mac: h.mac, vendor: h.vendor, hostname: h.hostname,
          website: h.website, os: h.os,
          firstSeen: h.first_seen || new Date().toISOString(),
          lastSeen: h.last_seen || new Date().toISOString(),
          scanIds: [],
          ports: h.ports.map((p) => ({
            port: p.port, state: p.state, service: p.service || '',
            endpoints: (p.endpoints || []).map((e: { path: string; description: string }) => ({ path: e.path, description: e.description })),
            vulnerabilities: p.vulnerabilities.map((v) => ({ id: v.cve_id, score: v.score || 0, url: v.url || '', isExploit: v.is_exploit })),
          })),
        }))
        set((state) => {
          const existingByIp = new Map(state.hosts.map((h) => [h.ip, h]))
          const merged = dbHosts.map((dbHost) => {
            const existing = existingByIp.get(dbHost.ip)
            if (!existing) return dbHost
            const existingPortMap = new Map((existing.ports || []).map((p) => [p.port, p]))
            return {
              ...dbHost,
              ports: (dbHost.ports || []).map((dbPort) => {
                const existingPort = existingPortMap.get(dbPort.port)
                return existingPort?.endpoints?.length ? { ...dbPort, endpoints: existingPort.endpoints } : dbPort
              }),
            }
          })
          return { hosts: merged }
        })
      } catch (e) {
        console.error('Failed to fetch discovered hosts:', e)
      }
    },
  })
)

// ── Theme ─────────────────────────────────────────────────────────────────────

interface ThemeState {
  theme: 'dark' | 'light'
  toggleTheme: () => void
}

export const useThemeStore = create<ThemeState>()(
  persist(
    (set) => ({
      theme: 'dark',
      toggleTheme: () => set((s) => ({ theme: s.theme === 'dark' ? 'light' : 'dark' })),
    }),
    { name: 'recoon-theme' }
  )
)

// ── CMD Tabs ──────────────────────────────────────────────────────────────────

export interface CmdMessage {
  id: string
  role: 'user' | 'output'
  content: string
  timestamp: string
}

export interface CmdTab {
  id: string
  name: string
  messages: CmdMessage[]
  cmdHistory: string[]
  metadata?: Record<string, string>
}

const makeTab = (n: number): CmdTab => ({
  id: makeId(),
  name: `Terminal ${n}`,
  messages: [],
  cmdHistory: [],
})

interface CmdTabsState {
  tabs: CmdTab[]
  activeTabId: string
  loadingTabs: Record<string, boolean>
  addTab: () => string
  removeTab: (id: string) => void
  renameTab: (id: string, name: string) => void
  setActiveTab: (id: string) => void
  addMessage: (tabId: string, message: CmdMessage) => void
  addHistory: (tabId: string, cmd: string) => void
  setLoading: (tabId: string, loading: boolean) => void
  setTabMetadata: (id: string, metadata: Record<string, string>) => void
}

const initialTab = makeTab(1)

export const useCmdTabsStore = create<CmdTabsState>()(
  persist(
    (set, get) => ({
      tabs: [initialTab],
      activeTabId: initialTab.id,
      loadingTabs: {},

      addTab: () => {
        const n = get().tabs.length + 1
        const tab = makeTab(n)
        set((s) => ({ tabs: [...s.tabs, tab], activeTabId: tab.id }))
        return tab.id
      },

      removeTab: (id) =>
        set((s) => {
          if (s.tabs.length === 1) return s
          const idx = s.tabs.findIndex((t) => t.id === id)
          const next = s.tabs[idx === 0 ? 1 : idx - 1]
          return { tabs: s.tabs.filter((t) => t.id !== id), activeTabId: s.activeTabId === id ? next.id : s.activeTabId }
        }),

      renameTab: (id, name) => set((s) => ({ tabs: s.tabs.map((t) => t.id === id ? { ...t, name } : t) })),
      setActiveTab: (id) => set({ activeTabId: id }),

      addMessage: (tabId, message) =>
        set((s) => ({ tabs: s.tabs.map((t) => t.id === tabId ? { ...t, messages: [...t.messages, message] } : t) })),

      addHistory: (tabId, cmd) =>
        set((s) => ({ tabs: s.tabs.map((t) => t.id === tabId ? { ...t, cmdHistory: [...t.cmdHistory, cmd].slice(-100) } : t) })),

      setLoading: (tabId, loading) =>
        set((s) => ({ loadingTabs: { ...s.loadingTabs, [tabId]: loading } })),

      setTabMetadata: (id, metadata) =>
        set((s) => ({ tabs: s.tabs.map((t) => t.id === id ? { ...t, metadata: { ...t.metadata, ...metadata } } : t) })),
    }),
    {
      name: 'recoon-terminals',
      partialize: (s) => ({ tabs: s.tabs, activeTabId: s.activeTabId }),
    }
  )
)
