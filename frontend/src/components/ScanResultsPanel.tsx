'use client'

import { useEffect, useRef, useState, useCallback, useMemo } from 'react'
import { useQuery, useQueries, useMutation } from '@tanstack/react-query'
import {
  X,
  Loader2,
  CheckCircle,
  XCircle,
  Target,
  Table,
  Network,
  Monitor,
  Server,
  RefreshCw,
  Trash2,
  ChevronRight,
  ChevronLeft,
  History,
  Clock,
  Maximize2,
  Minimize2,
  Scan,
  ChevronDown,
  Shield,
  Info,
  Crosshair,
  ExternalLink,
  AlertTriangle,
  Zap,
  Download,
} from 'lucide-react'
import { useScanStore, useAppStore, useNotificationStore, useScanHistoryStore, useMsfModuleStore, type DiscoveredHost, type ScanRecord, type PortInfo, type Vulnerability, type Endpoint } from '@/lib/store'
import { api, type ScanRequest } from '@/lib/api'
import { cn } from '@/lib/utils'

interface Host {
  ip: string
  mac?: string
  vendor?: string
  hostname?: string
  website?: string
  os?: string
  ports?: PortInfo[]
}

interface ScanResultData {
  status: string
  hosts?: Host[]
  raw_output?: string
  output?: string
  scan_type?: string
  target?: string
}

interface TaskResult {
  task_id: string
  task_name: string
  status: string
  result?: string | ScanResultData | null
  error?: string | null
  started_at?: string | null
  completed_at?: string | null
}

type ViewMode = 'table' | 'graph' | 'history' | 'raw'

type ScanActionType = 'port' | 'version' | 'os' | 'vulnerability'

interface ScanActionItem {
  type: ScanActionType
  label: string
  icon: React.ReactNode
  description: string
}

// Parse vulnerability line from nmap vulners script
// Format: ID	SCORE	URL	*EXPLOIT* (optional)
function parseVulnerabilityLine(line: string): Vulnerability | null {
  // Clean up the line - remove leading pipes and extra whitespace
  const cleanLine = line.replace(/^\s*\|+\s*/, '').replace(/\|+\s*$/, '').trim()

  // Skip CPE lines and empty lines
  if (!cleanLine || cleanLine.startsWith('cpe:') || cleanLine.includes('cpe:/')) {
    return null
  }

  // Match patterns like: CVE-2024-6387	8.1	https://vulners.com/cve/CVE-2024-6387
  // or with *EXPLOIT* marker at the end
  // Also handles tab-separated values
  const vulnMatch = cleanLine.match(/^([A-Z0-9\-:_]+)\s+([\d.]+)\s+(https?:\/\/[^\s]+)\s*(\*EXPLOIT\*)?/i)
  if (vulnMatch) {
    return {
      id: vulnMatch[1],
      score: parseFloat(vulnMatch[2]),
      url: vulnMatch[3],
      isExploit: !!vulnMatch[4],
    }
  }
  return null
}

// Parse nmap output to extract hosts
function parseNmapOutput(output: string): Host[] {
  const hosts: Host[] = []

  // Extract URL→IP mapping from preamble added by mcp_server_wrapper
  const urlByIp: Record<string, string> = {}
  const urlPreamble = output.match(/\[\*\] URL target: (\S+)/)
  const ipPreamble = output.match(/\[\*\] Resolved IP: ([0-9.]+)/)
  if (urlPreamble && ipPreamble) {
    urlByIp[ipPreamble[1]] = urlPreamble[1]
  }

  // Split on newlines or pipe separators (handling various formats)
  const lines = output.split(/\n|\s+\|\s+/)
  let currentHost: Host | null = null
  let currentPort: PortInfo | null = null
  let inVulnersSection = false
  let inHttpEnumSection = false

  for (const line of lines) {
    // Clean the line - remove leading/trailing pipes and whitespace
    const trimmedLine = line.replace(/^\s*\|+\s*/, '').replace(/\|+\s*$/, '').trim()

    // Check for new host
    const hostMatch = trimmedLine.match(/Nmap scan report for (?:([^\s(]+)\s+\()?([0-9.]+)\)?/)
    if (hostMatch) {
      if (currentHost) hosts.push(currentHost)
      const detectedIp = hostMatch[2] || hostMatch[1]
      currentHost = {
        ip: detectedIp,
        hostname: hostMatch[1] !== hostMatch[2] ? hostMatch[1] : undefined,
        website: urlByIp[detectedIp],
        ports: [],
      }
      currentPort = null
      inVulnersSection = false
      inHttpEnumSection = false
      continue
    }

    // Check for port line
    const portMatch = trimmedLine.match(/^(\d+)\/(\w+)\s+(\w+)\s+(.*)$/)
    if (portMatch && currentHost) {
      currentPort = {
        port: parseInt(portMatch[1]),
        state: portMatch[3],
        service: portMatch[4].trim(),
        vulnerabilities: [],
        endpoints: [],
      }
      currentHost.ports = currentHost.ports || []
      currentHost.ports.push(currentPort)
      inVulnersSection = false
      inHttpEnumSection = false
      continue
    }

    // Check for vulners or http-enum section start
    if (trimmedLine.includes('vulners:')) {
      inVulnersSection = true
      inHttpEnumSection = false
      continue
    }
    if (trimmedLine.includes('http-enum:')) {
      inHttpEnumSection = true
      inVulnersSection = false
      continue
    }

    // Parse http-enum endpoint lines: "/path: description"
    if (inHttpEnumSection && currentPort && trimmedLine.startsWith('/')) {
      const colonIdx = trimmedLine.indexOf(':')
      if (colonIdx > 1) {
        const path = trimmedLine.slice(0, colonIdx).trim()
        const description = trimmedLine.slice(colonIdx + 1).trim()
        currentPort.endpoints = currentPort.endpoints || []
        currentPort.endpoints.push({ path, description })
      } else if (!trimmedLine) {
        inHttpEnumSection = false
      }
      continue
    }

    // Parse vulnerability lines when in vulners section
    if (inVulnersSection && currentPort) {
      const vuln = parseVulnerabilityLine(trimmedLine)
      if (vuln) {
        currentPort.vulnerabilities = currentPort.vulnerabilities || []
        currentPort.vulnerabilities.push(vuln)
      }
    }

    // vuln NSE script format: "IDs:  CVE:CVE-2017-0144"
    if (currentPort && /\bIDs?\b.*CVE:/i.test(trimmedLine)) {
      const cveRe = /CVE:?(CVE-\d{4}-\d+)/gi
      let m
      while ((m = cveRe.exec(trimmedLine)) !== null) {
        const cveId = m[1]
        currentPort.vulnerabilities = currentPort.vulnerabilities || []
        if (!currentPort.vulnerabilities.find(v => v.id === cveId)) {
          currentPort.vulnerabilities.push({
            id: cveId,
            score: 0,
            url: `https://vulners.com/cve/${cveId}`,
            isExploit: false,
          })
        }
      }
    }

    // Check for MAC address
    const macMatch = trimmedLine.match(/MAC Address:\s+([0-9A-F:]+)\s*\(([^)]*)\)?/i)
    if (macMatch && currentHost) {
      currentHost.mac = macMatch[1]
      currentHost.vendor = macMatch[2]
    }

    // OS detection
    const osDetailsMatch = trimmedLine.match(/OS details:\s*(.+)/i)
    if (osDetailsMatch && currentHost) {
      currentHost.os = osDetailsMatch[1].trim()
    } else if (!currentHost?.os) {
      const runningMatch = trimmedLine.match(/Running(?:\s*\(JUST GUESSING\))?:\s*(.+)/i)
      if (runningMatch && currentHost) {
        currentHost.os = runningMatch[1].trim()
      }
    }
  }

  if (currentHost) hosts.push(currentHost)
  return hosts
}

export function ScanResultsPanel() {
  const { activeTaskIds, addTaskId, removeTaskId } = useScanStore()
  const isScanning = activeTaskIds.length > 0
  const { msfCheckRunning } = useMsfModuleStore()
  const { setShowScanResults } = useAppStore()
  const { addNotification } = useNotificationStore()
  const {
    scans,
    hosts: allHosts,
    isExpanded,
    addScan,
    addOrUpdateHost,
    removeHost,
    clearHistory,
    setExpanded,
    fetchScans,
    fetchHosts,
  } = useScanHistoryStore()

  const [viewMode, setViewMode] = useState<ViewMode>('table')
  const [isMinimized, setIsMinimized] = useState(false)
  const [panelWidth, setPanelWidth] = useState(620)
  const [isResizing, setIsResizing] = useState(false)
  const [scanError, setScanError] = useState<string | null>(null)
  const [lastCompletedTask, setLastCompletedTask] = useState<TaskResult | null>(null)
  const notifiedTasksRef = useRef<Set<string>>(new Set())
  const processedTasksRef = useRef<Set<string>>(new Set())
  const panelRef = useRef<HTMLDivElement>(null)
  const hasFetchedRef = useRef(false)

  // Fetch scan history and hosts from API on mount
  useEffect(() => {
    if (!hasFetchedRef.current) {
      hasFetchedRef.current = true
      fetchScans()
      fetchHosts()
    }
  }, [fetchScans, fetchHosts])

  // Handle panel resize
  useEffect(() => {
    const handleMouseMove = (e: MouseEvent) => {
      if (!isResizing) return
      const newWidth = window.innerWidth - e.clientX
      // Min 300px, max 900px
      setPanelWidth(Math.min(Math.max(newWidth, 300), 900))
    }

    const handleMouseUp = () => {
      setIsResizing(false)
      document.body.style.cursor = ''
      document.body.style.userSelect = ''
    }

    if (isResizing) {
      document.body.style.cursor = 'ew-resize'
      document.body.style.userSelect = 'none'
      document.addEventListener('mousemove', handleMouseMove)
      document.addEventListener('mouseup', handleMouseUp)
    }

    return () => {
      document.removeEventListener('mousemove', handleMouseMove)
      document.removeEventListener('mouseup', handleMouseUp)
    }
  }, [isResizing])

  // Scan mutations for dropdown actions
  const nmapScanMutation = useMutation({
    mutationFn: (request: ScanRequest) => api.startNmapScan(request),
    onSuccess: (data) => {
      addTaskId(data.task_id)
      setScanError(null)
    },
    onError: () => setScanError('Failed to start scan — backend may be unavailable. Please try again.'),
  })

  const vulnScanMutation = useMutation({
    mutationFn: (request: ScanRequest) => api.startVulnerabilityScan(request),
    onSuccess: (data) => {
      addTaskId(data.task_id)
      setScanError(null)
    },
    onError: () => setScanError('Failed to start scan — backend may be unavailable. Please try again.'),
  })

  const handleScanAction = (target: string, actionType: ScanActionType, port?: number) => {
    // Build proper nmap options - nmap uses -p for port, not IP:port format
    const portOption = port ? `-p ${port}` : ''

    switch (actionType) {
      case 'port':
        nmapScanMutation.mutate({ target, options: '-sV -T4 -F' })
        break
      case 'version':
        nmapScanMutation.mutate({ target, options: `${portOption} -sV -T4`.trim() })
        break
      case 'os':
        nmapScanMutation.mutate({ target, options: '-O --osscan-guess -T4' })
        break
      case 'vulnerability':
        // Route through the dedicated vulnerability endpoint (two-phase docker exec,
        // no NyxStrike timeout risk, process is properly awaited)
        vulnScanMutation.mutate({ target })
        break
    }
  }

  // Poll all active task IDs in parallel — one query per running scan
  const taskQueries = useQueries({
    queries: activeTaskIds.map((id) => ({
      queryKey: ['task-result', id],
      queryFn: () => api.getTaskResult(id) as Promise<TaskResult>,
      enabled: true,
      refetchInterval: 2000,
      retry: 3,
      retryDelay: 2000,
    })),
  })

  const processScanResult = useCallback((result: TaskResult) => {

    const scanId = `scan_${Date.now()}`
    let hosts: Host[] = []
    let detectedScanType: 'arp' | 'nmap' | 'vulnerability' | 'tool' = 'nmap'
    let rawOutput: unknown = result.result

    const isToolExecution = result.task_name.toLowerCase().startsWith('tool:')

    if (result.result && typeof result.result !== 'string') {
      const data = result.result as ScanResultData & { output?: string }
      if (data.hosts) {
        hosts = data.hosts
        detectedScanType = 'arp'
      } else if (isToolExecution && data.output != null) {
        // NyxStrike tool result — use plain output for raw view; try to extract hosts
        detectedScanType = 'tool'
        rawOutput = data.output
        if (typeof data.output === 'string') {
          hosts = parseNmapOutput(data.output)
        }
      }
    } else if (result.result && typeof result.result === 'string') {
      hosts = parseNmapOutput(result.result)
    }

    if (!isToolExecution) {
      if (result.task_name.toLowerCase().includes('arp')) {
        detectedScanType = 'arp'
      } else if (result.task_name.toLowerCase().includes('vulnerability')) {
        detectedScanType = 'vulnerability'
      }
    }

    const scanRecord: ScanRecord = {
      id: scanId,
      taskId: result.task_id,
      taskName: result.task_name,
      scanType: detectedScanType,
      target: result.task_name.includes(':') ? result.task_name.split(':')[1]?.trim() || 'Local Network' : 'Local Network',
      status: result.status as 'completed' | 'failed',
      startedAt: result.started_at || new Date().toISOString(),
      completedAt: result.completed_at || new Date().toISOString(),
      hostsFound: hosts.length,
      rawResult: rawOutput,
    }
    addScan(scanRecord)

    hosts.forEach((host) => {
      addOrUpdateHost(host, scanId)
    })
  }, [addScan, addOrUpdateHost])

  // Process each task query independently — runs whenever any task status changes
  const taskStatusKey = taskQueries
    .map((q) => `${(q.data as TaskResult | undefined)?.task_id ?? ''}:${(q.data as TaskResult | undefined)?.status ?? ''}:${q.isError ? 'err' : 'ok'}`)
    .join('|')

  useEffect(() => {
    taskQueries.forEach(({ data, isError, failureCount }) => {
      const taskResult = data as TaskResult | undefined

      // Permanently lost — drop this task from active tracking
      if (isError && (failureCount ?? 0) >= 3 && taskResult?.task_id) {
        removeTaskId(taskResult.task_id)
        setScanError('Scan tracking lost — the backend may have restarted. Check History for results.')
        return
      }

      if (!taskResult || (taskResult.status !== 'completed' && taskResult.status !== 'failed')) return
      if (processedTasksRef.current.has(taskResult.task_id)) return

      processedTasksRef.current.add(taskResult.task_id)
      removeTaskId(taskResult.task_id)
      setLastCompletedTask(taskResult)

      if (taskResult.status === 'completed') {
        processScanResult(taskResult)
        fetchScans()
        fetchHosts()
      }

      if (!notifiedTasksRef.current.has(taskResult.task_id)) {
        notifiedTasksRef.current.add(taskResult.task_id)
        addNotification({
          task_id: taskResult.task_id,
          task_name: taskResult.task_name,
          status: taskResult.status,
          summary: taskResult.status === 'completed'
            ? `Scan completed: ${taskResult.task_name}`
            : `Scan failed: ${taskResult.error || 'Unknown error'}`,
          timestamp: new Date().toISOString(),
          seen: false,
        })
      }
    })
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [taskStatusKey])

  const refreshMutation = useMutation({
    mutationFn: () => api.startArpScan(),
    onSuccess: (data) => {
      addTaskId(data.task_id)
      setScanError(null)
    },
  })

  const handleClose = () => {
    setShowScanResults(false)
  }

  const handleClearHistory = async () => {
    if (confirm('Are you sure you want to delete all scan history?')) {
      await clearHistory()
      processedTasksRef.current.clear()
    }
  }

  const handleRefresh = () => {
    processedTasksRef.current.clear()
    notifiedTasksRef.current.clear()
    refreshMutation.mutate()
  }

  const handleDownloadReport = () => {
    const date = new Date().toISOString().slice(0, 10)
    const totalPorts = allHosts.reduce((a, h) => a + (h.ports?.length ?? 0), 0)
    const totalVulns = allHosts.reduce(
      (a, h) => a + (h.ports?.reduce((pa, p) => pa + (p.vulnerabilities?.length ?? 0), 0) ?? 0), 0
    )
    const totalExploits = allHosts.reduce(
      (a, h) => a + (h.ports?.reduce((pa, p) => pa + (p.vulnerabilities?.filter(v => v.isExploit).length ?? 0), 0) ?? 0), 0
    )

    // ── Static SVG network map ──────────────────────────────────────────────
    const svgW = 920, svgH = 520
    // Kali pinned left; subnet clusters orbit the right-centre area
    const kaliSvgX = 72, kaliSvgY = svgH / 2
    const netCX = svgW * 0.56, netCY = svgH / 2   // ~515, 260

    const subnetMap = new Map<string, DiscoveredHost[]>()
    allHosts.forEach(h => {
      const sn = h.ip.split('.').slice(0, 3).join('.')
      if (!subnetMap.has(sn)) subnetMap.set(sn, [])
      subnetMap.get(sn)!.push(h)
    })
    const subnetArr = Array.from(subnetMap.entries())
    const subnetRadius = Math.min(190, 110 + subnetArr.length * 20)
    const maxHosts = Math.max(...subnetArr.map(([, h]) => h.length), 1)
    const baseHostRadius = Math.min(130, 50 + maxHosts * 10)

    // Grid background lines
    let gridSvg = ''
    for (let x = 0; x <= svgW; x += 40)
      gridSvg += '<line x1="' + x + '" y1="0" x2="' + x + '" y2="' + svgH + '" stroke="#1e3a5f" stroke-width="0.5" opacity="0.4"/>'
    for (let y = 0; y <= svgH; y += 40)
      gridSvg += '<line x1="0" y1="' + y + '" x2="' + svgW + '" y2="' + y + '" stroke="#1e3a5f" stroke-width="0.5" opacity="0.4"/>'

    let svgLines = ''   // drawn first (behind nodes)
    let svgGroups = ''  // drawn second

    subnetArr.forEach(([subnet, snHosts], si) => {
      const sAngle = (2 * Math.PI * si / Math.max(subnetArr.length, 1)) - Math.PI / 2
      const scx = (netCX + subnetRadius * Math.cos(sAngle)).toFixed(1)
      const scy = (netCY + subnetRadius * Math.sin(sAngle)).toFixed(1)
      const hr = Math.min(baseHostRadius, 40 + snHosts.length * 12)

      // Kali → subnet line (from left node)
      svgLines += '<line x1="' + kaliSvgX + '" y1="' + kaliSvgY + '" x2="' + scx + '" y2="' + scy + '" stroke="#7c3aed" stroke-width="2" opacity="0.35"/>'

      // Subnet boundary circle and labels
      svgGroups += '<circle cx="' + scx + '" cy="' + scy + '" r="' + (hr + 35) + '" fill="rgba(59,130,246,0.05)" stroke="#3b82f6" stroke-width="1.5" stroke-dasharray="8,4" opacity="0.5"/>'
      svgGroups += '<text x="' + scx + '" y="' + (parseFloat(scy) - hr - 42).toFixed(1) + '" text-anchor="middle" fill="#60a5fa" font-size="11" font-family="monospace" font-weight="bold">' + subnet + '.x</text>'
      svgGroups += '<text x="' + scx + '" y="' + (parseFloat(scy) - hr - 28).toFixed(1) + '" text-anchor="middle" fill="#94a3b8" font-size="9">(' + snHosts.length + ' host' + (snHosts.length !== 1 ? 's' : '') + ')</text>'

      snHosts.forEach((h, hi) => {
        const hAngle = (2 * Math.PI * hi / Math.max(snHosts.length, 1)) - Math.PI / 2
        const hx = (parseFloat(scx) + hr * Math.cos(hAngle)).toFixed(1)
        const hy = (parseFloat(scy) + hr * Math.sin(hAngle)).toFixed(1)
        const hasVuln = (h.ports ?? []).some(p => (p.vulnerabilities?.length ?? 0) > 0)
        const hasPort = (h.ports?.length ?? 0) > 0
        const color = hasVuln ? '#ef4444' : hasPort ? '#f59e0b' : '#22c55e'

        // subnet → host line
        svgGroups += '<line x1="' + scx + '" y1="' + scy + '" x2="' + hx + '" y2="' + hy + '" stroke="' + color + '" stroke-width="1.5" opacity="0.6"/>'
        // host circle
        svgGroups += '<circle cx="' + hx + '" cy="' + hy + '" r="18" fill="#1e293b" stroke="' + color + '" stroke-width="2.5"/>'
        // port count badge
        if (hasPort) {
          svgGroups += '<circle cx="' + (parseFloat(hx) + 12).toFixed(1) + '" cy="' + (parseFloat(hy) - 12).toFixed(1) + '" r="8" fill="#dc2626"/>'
          svgGroups += '<text x="' + (parseFloat(hx) + 12).toFixed(1) + '" y="' + (parseFloat(hy) - 9).toFixed(1) + '" text-anchor="middle" fill="white" font-size="8" font-weight="bold">' + (h.ports?.length ?? 0) + '</text>'
        }
        // IP label
        svgGroups += '<rect x="' + (parseFloat(hx) - 38).toFixed(1) + '" y="' + (parseFloat(hy) + 20).toFixed(1) + '" width="76" height="16" rx="4" fill="#0f172a" stroke="#334155" stroke-width="1"/>'
        svgGroups += '<text x="' + hx + '" y="' + (parseFloat(hy) + 31).toFixed(1) + '" text-anchor="middle" fill="#e2e8f0" font-size="9" font-family="monospace" font-weight="500">' + h.ip + '</text>'
      })

      // Subnet router icon (drawn on top of host lines)
      svgGroups += '<circle cx="' + scx + '" cy="' + scy + '" r="12" fill="#3b82f6" stroke="#60a5fa" stroke-width="2"/>'
      svgGroups += '<text x="' + scx + '" y="' + (parseFloat(scy) + 4).toFixed(1) + '" text-anchor="middle" fill="white" font-size="10">&#9889;</text>'
    })

    const kaliSvg =
      '<circle cx="' + kaliSvgX + '" cy="' + kaliSvgY + '" r="28" fill="#7c3aed" stroke="#a78bfa" stroke-width="3"/>' +
      '<text x="' + kaliSvgX + '" y="' + (kaliSvgY - 5) + '" text-anchor="middle" fill="white" font-size="9" font-weight="bold">Kali</text>' +
      '<text x="' + kaliSvgX + '" y="' + (kaliSvgY + 8) + '" text-anchor="middle" fill="#c4b5fd" font-size="8">scanner</text>'

    const legendSvg =
      '<g transform="translate(15,' + (svgH - 60) + ')">' +
      '<rect x="0" y="0" width="240" height="55" rx="6" fill="#0f172a" stroke="#334155" stroke-width="1"/>' +
      '<circle cx="15" cy="15" r="7" fill="#7c3aed"/><text x="28" y="19" fill="#94a3b8" font-size="9">Kali Scanner</text>' +
      '<circle cx="115" cy="15" r="7" fill="#1e293b" stroke="#22c55e" stroke-width="2"/><text x="128" y="19" fill="#94a3b8" font-size="9">Host (no ports)</text>' +
      '<circle cx="15" cy="40" r="7" fill="#1e293b" stroke="#f59e0b" stroke-width="2"/><text x="28" y="44" fill="#94a3b8" font-size="9">Open ports</text>' +
      '<circle cx="115" cy="40" r="7" fill="#1e293b" stroke="#ef4444" stroke-width="2"/><text x="128" y="44" fill="#94a3b8" font-size="9">Vulnerabilities</text>' +
      '</g>'

    const svgString = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ' + svgW + ' ' + svgH + '" style="width:100%;background:#0d1c2e;border-radius:12px;border:1px solid #1e3a5f">' +
      gridSvg + svgLines + svgGroups + kaliSvg + legendSvg + '</svg>'

    // ── Summary hosts table ─────────────────────────────────────────────────
    const hostsTableRows = allHosts.map(h => {
      const portBadges = (h.ports ?? []).map(p => {
        const hasV = (p.vulnerabilities?.length ?? 0) > 0
        return '<span class="badge' + (hasV ? ' badge-vuln' : '') + '">' + p.port + (p.service ? ' ' + p.service : '') + '</span>'
      }).join(' ')
      const hVulns = (h.ports ?? []).reduce((a, p) => a + (p.vulnerabilities?.length ?? 0), 0)
      return '<tr>' +
        '<td><code>' + h.ip + '</code></td>' +
        '<td>' + (h.hostname || '—') + '</td>' +
        '<td>' + (h.vendor || '—') + '</td>' +
        '<td>' + (h.os ? h.os.split(',')[0].trim().substring(0, 30) : '—') + '</td>' +
        '<td>' + (h.ports?.length ?? 0) + '</td>' +
        '<td class="ports-cell">' + (portBadges || '—') + '</td>' +
        '<td' + (hVulns > 0 ? ' class="vuln-count"' : '') + '>' + (hVulns > 0 ? String(hVulns) : '—') + '</td>' +
        '</tr>'
    }).join('\n')

    // ── Per-host detail sections ────────────────────────────────────────────
    function cvssColor(score: number) {
      return score >= 9 ? '#ef4444' : score >= 7 ? '#f97316' : score >= 4 ? '#f59e0b' : '#22c55e'
    }
    function cvssLabel(score: number) {
      return score >= 9 ? 'Critical' : score >= 7 ? 'High' : score >= 4 ? 'Medium' : 'Low'
    }

    const hostDetailSections = allHosts.map(h => {
      const vulnCount = (h.ports ?? []).reduce((a, p) => a + (p.vulnerabilities?.length ?? 0), 0)
      const exploitCount = (h.ports ?? []).reduce((a, p) => a + (p.vulnerabilities?.filter(v => v.isExploit).length ?? 0), 0)
      const statBadges =
        '<span class="hstat">' + (h.ports?.length ?? 0) + ' ports</span>' +
        (vulnCount > 0 ? '<span class="hstat vuln">' + vulnCount + ' vulns</span>' : '') +
        (exploitCount > 0 ? '<span class="hstat exploit">' + exploitCount + ' exploits</span>' : '')

      let portsHtml = ''
      if (h.ports && h.ports.length > 0) {
        portsHtml = '<table class="inner-table"><thead><tr>' +
          '<th>Port</th><th>State</th><th>Service</th><th>CVEs / Vulnerabilities</th><th>Endpoints</th>' +
          '</tr></thead><tbody>'
        h.ports.forEach(p => {
          let vulnHtml = '<span class="no-data">—</span>'
          if (p.vulnerabilities && p.vulnerabilities.length > 0) {
            vulnHtml = p.vulnerabilities.map(v => {
              const c = cvssColor(v.score)
              const lbl = cvssLabel(v.score)
              return '<div class="cve-row">' +
                (v.url ? '<a href="' + v.url + '" target="_blank" class="cve-id">' + v.id + '</a>' : '<span class="cve-id">' + v.id + '</span>') +
                ' <span class="cvss-badge" style="background:' + c + '22;color:' + c + ';border:1px solid ' + c + '44">' + v.score.toFixed(1) + ' ' + lbl + '</span>' +
                (v.isExploit ? ' <span class="exploit-badge">EXPLOIT</span>' : '') +
                '</div>'
            }).join('')
          }
          const endpointHtml = (p.endpoints && p.endpoints.length > 0)
            ? p.endpoints.map(e => '<div class="ep-row"><code>' + e.path + '</code>' + (e.description ? ' <span class="ep-desc">— ' + e.description + '</span>' : '') + '</div>').join('')
            : '<span class="no-data">—</span>'
          portsHtml += '<tr>' +
            '<td><code class="port-num">' + p.port + '</code></td>' +
            '<td><span class="state-badge state-' + p.state + '">' + p.state + '</span></td>' +
            '<td>' + (p.service || '—') + '</td>' +
            '<td class="vuln-cell">' + vulnHtml + '</td>' +
            '<td class="ep-cell">' + endpointHtml + '</td>' +
            '</tr>'
        })
        portsHtml += '</tbody></table>'
      } else {
        portsHtml = '<p class="no-ports">No open ports discovered for this host.</p>'
      }

      return '<details class="host-detail">' +
        '<summary class="host-summary">' +
          '<span class="host-ip">' + h.ip + '</span>' +
          (h.hostname ? ' <span class="host-meta">' + h.hostname + '</span>' : '') +
          (h.os ? ' <span class="host-meta os">' + h.os.split(',')[0].trim().substring(0, 35) + '</span>' : '') +
          ' <span class="host-stats">' + statBadges + '</span>' +
        '</summary>' +
        '<div class="host-body">' + portsHtml + '</div>' +
        '</details>'
    }).join('\n')

    // ── Scan history table ──────────────────────────────────────────────────
    const scansTableRows = scans.map(s => {
      const duration = s.completedAt && s.startedAt
        ? Math.round((new Date(s.completedAt).getTime() - new Date(s.startedAt).getTime()) / 1000) + 's'
        : '—'
      return '<tr>' +
        '<td>' + s.taskName + '</td>' +
        '<td><span class="tag tag-' + s.scanType + '">' + s.scanType + '</span></td>' +
        '<td><code>' + (s.target || 'local') + '</code></td>' +
        '<td><span class="tag tag-' + s.status + '">' + s.status + '</span></td>' +
        '<td>' + (s.hostsFound ?? 0) + '</td>' +
        '<td>' + duration + '</td>' +
        '<td>' + new Date(s.startedAt).toLocaleString() + '</td>' +
        '</tr>'
    }).join('\n')

    // ── Assemble HTML ───────────────────────────────────────────────────────
    const html = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>RECOON Network Report — ${date}</title>
<style>
  @import url('https://fonts.googleapis.com/css2?family=Press+Start+2P&display=swap');
  *{box-sizing:border-box;margin:0;padding:0}
  body{font-family:'Segoe UI',system-ui,sans-serif;background:#0f172a;color:#e2e8f0;line-height:1.5}
  .arcade{font-family:'Press Start 2P',monospace}
  .page{max-width:1400px;margin:0 auto;padding:32px 24px}
  header{display:flex;align-items:center;justify-content:space-between;margin-bottom:32px;padding-bottom:20px;border-bottom:1px solid #1e3a5f}
  .logo{font-size:22px;font-weight:700;color:#a78bfa;letter-spacing:.5px}
  .logo span{color:#64748b;font-weight:400;font-size:14px;margin-left:8px}
  .meta{font-size:12px;color:#64748b}
  .cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:16px;margin-bottom:32px}
  .card{background:#1e293b;border:1px solid #334155;border-radius:12px;padding:20px;text-align:center}
  .card-val{font-size:32px;font-weight:700;color:#a78bfa}
  .card-lbl{font-size:11px;text-transform:uppercase;letter-spacing:.8px;color:#64748b;margin-top:4px}
  .card.warn .card-val{color:#f59e0b}
  .card.danger .card-val{color:#ef4444}
  .section{margin-bottom:40px}
  h2{font-size:16px;font-weight:600;color:#94a3b8;text-transform:uppercase;letter-spacing:.8px;margin-bottom:16px;display:flex;align-items:center;gap:8px}
  h2::before{content:'';display:inline-block;width:3px;height:16px;background:#7c3aed;border-radius:2px}
  .net-wrap{overflow-x:auto}
  table{width:100%;border-collapse:collapse;background:#1e293b;border-radius:12px;overflow:hidden;border:1px solid #334155}
  thead tr{background:#0f2037}
  th{padding:10px 14px;text-align:left;font-size:11px;text-transform:uppercase;letter-spacing:.7px;color:#64748b;font-weight:600;white-space:nowrap}
  td{padding:10px 14px;font-size:13px;border-top:1px solid #1e2940;vertical-align:top}
  tr:hover td{background:#1a2a40}
  code{font-family:'Cascadia Code','Fira Code',monospace;font-size:12px;color:#7dd3fc}
  .badge{display:inline-block;padding:2px 6px;border-radius:4px;font-size:11px;background:#1e3a5f;color:#7dd3fc;margin:1px;font-family:monospace}
  .badge-vuln{background:#4c1d1d;color:#f87171}
  .ports-cell,.vuln-cell,.ep-cell{max-width:240px}
  .vuln-count{color:#f87171;font-weight:600}
  .tag{display:inline-block;padding:1px 8px;border-radius:999px;font-size:11px;font-weight:500}
  .tag-arp,.tag-nmap{background:#1e3a5f;color:#7dd3fc}
  .tag-vulnerability{background:#2d1b4e;color:#c084fc}
  .tag-completed{background:#14532d;color:#86efac}
  .tag-failed{background:#4c1d1d;color:#f87171}
  /* Host detail accordions */
  .host-detail{background:#1e293b;border:1px solid #334155;border-radius:10px;margin-bottom:8px;overflow:hidden}
  .host-summary{list-style:none;padding:12px 16px;cursor:pointer;display:flex;align-items:center;gap:8px;flex-wrap:wrap}
  .host-summary::-webkit-details-marker{display:none}
  .host-summary::before{content:'▶';font-size:9px;color:#64748b;flex-shrink:0;transition:transform .15s}
  details[open] .host-summary::before{transform:rotate(90deg)}
  .host-summary:hover{background:#263045}
  .host-ip{font-family:monospace;font-size:14px;font-weight:700;color:#7dd3fc}
  .host-meta{font-size:12px;color:#64748b}
  .host-meta.os{color:#94a3b8}
  .host-stats{margin-left:auto;display:flex;gap:6px}
  .hstat{padding:2px 8px;border-radius:999px;font-size:11px;background:#1e3a5f;color:#7dd3fc}
  .hstat.vuln{background:#4c1d1d;color:#f87171}
  .hstat.exploit{background:#5b1c8b;color:#d8b4fe}
  .host-body{padding:0 16px 16px}
  .inner-table{width:100%;border-collapse:collapse;background:#0f172a;border-radius:8px;overflow:hidden;border:1px solid #1e3a5f;margin-top:8px}
  .inner-table th{background:#0a1628;padding:8px 12px;font-size:10px;letter-spacing:.6px;color:#475569}
  .inner-table td{padding:8px 12px;font-size:12px;border-top:1px solid #1e2940;vertical-align:top}
  .port-num{font-size:13px;font-weight:700;color:#38bdf8}
  .state-badge{padding:1px 7px;border-radius:999px;font-size:10px;font-weight:600}
  .state-open{background:#14532d;color:#86efac}
  .state-closed,.state-filtered{background:#1e293b;color:#64748b}
  .cve-row{display:flex;align-items:center;gap:6px;padding:2px 0;flex-wrap:wrap}
  .cve-id{font-family:monospace;font-size:11px;color:#7dd3fc;text-decoration:none}
  .cve-id:hover{color:#38bdf8;text-decoration:underline}
  .cvss-badge{padding:1px 7px;border-radius:999px;font-size:10px;font-weight:600}
  .exploit-badge{background:#5b1c8b;color:#d8b4fe;padding:1px 6px;border-radius:4px;font-size:10px;font-weight:700;letter-spacing:.3px}
  .ep-row{padding:1px 0;font-size:11px}
  .ep-desc{color:#64748b}
  .no-data{color:#475569;font-size:11px}
  .no-ports{font-size:12px;color:#475569;padding:12px 0;font-style:italic}
  footer{margin-top:40px;padding-top:20px;border-top:1px solid #1e293b;font-size:11px;color:#475569;text-align:center}
</style>
</head>
<body>
<div class="page">
  <header>
    <div>
      <div class="logo"><span class="arcade">RECOON</span> <span>Network Discovery Report</span></div>
      <div class="meta">Generated ${new Date().toLocaleString()} &nbsp;·&nbsp; ${date}</div>
    </div>
  </header>

  <div class="cards">
    <div class="card"><div class="card-val">${allHosts.length}</div><div class="card-lbl">Hosts Discovered</div></div>
    <div class="card"><div class="card-val">${totalPorts}</div><div class="card-lbl">Open Ports</div></div>
    <div class="card ${totalVulns > 0 ? 'warn' : ''}"><div class="card-val">${totalVulns}</div><div class="card-lbl">Vulnerabilities</div></div>
    <div class="card ${totalExploits > 0 ? 'danger' : ''}"><div class="card-val">${totalExploits}</div><div class="card-lbl">Exploitable</div></div>
    <div class="card"><div class="card-val">${scans.length}</div><div class="card-lbl">Scans Run</div></div>
  </div>

  <div class="section">
    <h2>Network Map</h2>
    <div class="net-wrap">${svgString}</div>
  </div>

  <div class="section">
    <h2>Hosts Summary</h2>
    <table>
      <thead><tr><th>IP</th><th>Hostname</th><th>Vendor</th><th>OS</th><th>Open Ports</th><th>Port Detail</th><th>Vulns</th></tr></thead>
      <tbody>${hostsTableRows}</tbody>
    </table>
  </div>

  <div class="section">
    <h2>Host Details</h2>
    ${hostDetailSections || '<p style="color:#475569;font-size:13px;padding:8px 0">No hosts discovered yet.</p>'}
  </div>

  <div class="section">
    <h2>Scan History</h2>
    <table>
      <thead><tr><th>Task</th><th>Type</th><th>Target</th><th>Status</th><th>Hosts Found</th><th>Duration</th><th>Started</th></tr></thead>
      <tbody>${scansTableRows}</tbody>
    </table>
  </div>

  <footer><span class="arcade">RECOON</span> &mdash; AI-Powered Reconnaissance &amp; Penetration Testing Platform</footer>
</div>
</body>
</html>`

    const blob = new Blob([html], { type: 'text/html' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `recoon-report-${date}.html`
    a.click()
    URL.revokeObjectURL(url)
  }

  if (isMinimized) {
    return (
      <div className="fixed right-0 top-1/2 -translate-y-1/2 z-50">
        <button
          onClick={() => setIsMinimized(false)}
          className="flex items-center gap-2 bg-slate-800 border border-slate-700 px-3 py-4 rounded-l-lg hover:bg-slate-700 transition-colors"
        >
          <ChevronLeft className="w-5 h-5 text-primary-400" />
          <div className="flex flex-col items-center">
            <Target className="w-5 h-5 text-primary-400" />
            <span className="text-xs text-slate-400 mt-1">{allHosts.length}</span>
          </div>
        </button>
      </div>
    )
  }

  return (
    <div
      ref={panelRef}
      className="h-full flex flex-col bg-dark-100 border-l border-slate-700 relative"
      style={{ width: panelWidth }}
    >
      {/* Resize handle */}
      <div
        className="absolute left-0 top-0 bottom-0 w-1 cursor-ew-resize hover:bg-primary-500/50 active:bg-primary-500 transition-colors z-10"
        onMouseDown={(e) => {
          e.preventDefault()
          setIsResizing(true)
        }}
      />
      {/* Header */}
      <div className="flex items-center justify-between p-4 border-b border-slate-700">
        <div className="flex items-center gap-2">
          <Target className="w-5 h-5 text-primary-400" />
          <h2 className="text-lg font-semibold text-white">Scan Results</h2>
          <span className="text-xs bg-slate-700 px-2 py-0.5 rounded text-slate-300">
            {allHosts.length} hosts
          </span>
        </div>
        <div className="flex items-center gap-1">
          <button
            onClick={() => setExpanded(!isExpanded)}
            className="p-2 hover:bg-slate-700 rounded-lg transition-colors"
            title={isExpanded ? 'Collapse' : 'Expand'}
          >
            {isExpanded ? (
              <Minimize2 className="w-4 h-4 text-slate-400" />
            ) : (
              <Maximize2 className="w-4 h-4 text-slate-400" />
            )}
          </button>
          <button
            onClick={() => setIsMinimized(true)}
            className="p-2 hover:bg-slate-700 rounded-lg transition-colors"
            title="Minimize"
          >
            <ChevronRight className="w-4 h-4 text-slate-400" />
          </button>
          <button
            onClick={handleClose}
            className="p-2 hover:bg-slate-700 rounded-lg transition-colors"
            title="Close"
          >
            <X className="w-5 h-5 text-slate-400" />
          </button>
        </div>
      </div>

      {/* Action buttons */}
      <div className="flex items-center gap-2 p-3 border-b border-slate-700 flex-wrap">
        <button
          onClick={handleRefresh}
          disabled={refreshMutation.isPending}
          className={cn(
            'flex items-center gap-2 px-3 py-2 rounded-lg text-sm font-medium transition-colors',
            'bg-primary-600 text-white hover:bg-primary-700',
            refreshMutation.isPending && 'opacity-50 cursor-not-allowed'
          )}
        >
          <RefreshCw className={cn('w-4 h-4', refreshMutation.isPending && 'animate-spin')} />
          Refresh
        </button>
        {activeTaskIds.length > 0 && (
          <span className="flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg text-xs font-medium bg-amber-500/15 text-amber-400 border border-amber-500/20">
            <span className="w-1.5 h-1.5 rounded-full bg-amber-400 animate-pulse" />
            {activeTaskIds.length} scan{activeTaskIds.length > 1 ? 's' : ''} running
          </span>
        )}
        {msfCheckRunning && (
          <span className="flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg text-xs font-medium bg-purple-500/15 text-purple-400 border border-purple-500/20">
            <Loader2 className="w-3 h-3 animate-spin" />
            Checking exploit modules…
          </span>
        )}
        <button
          onClick={handleClearHistory}
          disabled={scans.length === 0}
          className={cn(
            'flex items-center gap-2 px-3 py-2 rounded-lg text-sm font-medium transition-colors',
            'bg-red-600/20 text-red-400 hover:bg-red-600/30',
            scans.length === 0 && 'opacity-50 cursor-not-allowed'
          )}
        >
          <Trash2 className="w-4 h-4" />
          Clear All
        </button>
        <button
          onClick={handleDownloadReport}
          disabled={allHosts.length === 0}
          className={cn(
            'flex items-center gap-2 px-3 py-2 rounded-lg text-sm font-medium transition-colors',
            'bg-emerald-600/20 text-emerald-400 hover:bg-emerald-600/30',
            allHosts.length === 0 && 'opacity-50 cursor-not-allowed'
          )}
          title="Download hosts discovery report as HTML"
        >
          <Download className="w-4 h-4" />
          Download Report
        </button>
      </div>

      {/* View mode tabs */}
      <div className="flex gap-1 p-2 border-b border-slate-700 bg-slate-800/50">
        <ViewModeButton
          active={viewMode === 'table'}
          onClick={() => setViewMode('table')}
          icon={<Table className="w-4 h-4" />}
          label="Hosts"
          count={allHosts.length}
        />
        <ViewModeButton
          active={viewMode === 'graph'}
          onClick={() => setViewMode('graph')}
          icon={<Network className="w-4 h-4" />}
          label="Graph"
        />
        <ViewModeButton
          active={viewMode === 'history'}
          onClick={() => setViewMode('history')}
          icon={<History className="w-4 h-4" />}
          label="History"
          count={scans.length}
        />
        <ViewModeButton
          active={viewMode === 'raw'}
          onClick={() => setViewMode('raw')}
          icon={<Monitor className="w-4 h-4" />}
          label="Raw"
        />
      </div>

      {/* Content */}
      <div className="flex-1 overflow-y-auto p-4">
        {isScanning && (
          <div className="mb-4">
            <StatusBanner status="running" />
          </div>
        )}

        {scanError && !isScanning && (
          <div className="mb-4 flex items-start gap-2 p-3 rounded-lg border bg-yellow-500/10 border-yellow-500/20">
            <AlertTriangle className="w-4 h-4 text-yellow-400 flex-shrink-0 mt-0.5" />
            <span className="text-sm text-yellow-400">{scanError}</span>
          </div>
        )}

        {lastCompletedTask && !isScanning && (
          <div className="mb-4">
            <StatusBanner status={lastCompletedTask.status} error={lastCompletedTask.error} />
          </div>
        )}

        {viewMode === 'table' && (
          <AllHostsTable
            hosts={allHosts}
            onScanAction={handleScanAction}
            onDeleteHost={removeHost}
            isScanning={isScanning || nmapScanMutation.isPending || vulnScanMutation.isPending}
          />
        )}
        {viewMode === 'graph' && <CumulativeNetworkGraph hosts={allHosts} />}
        {viewMode === 'history' && <ScanHistoryView scans={scans} />}
        {viewMode === 'raw' && (
          <div className="space-y-3">
            {scans.length === 0 && (
              <div className="text-center text-slate-500 py-8 text-sm">No scan output yet</div>
            )}
            {scans.map((scan) => (
              <div key={scan.id} className="bg-slate-800 rounded-lg overflow-hidden">
                <div className="flex items-center justify-between px-3 py-2 border-b border-slate-700">
                  <span className="text-xs font-medium text-white">{scan.taskName}</span>
                  <span className="text-xs text-slate-500">{new Date(scan.completedAt).toLocaleString()}</span>
                </div>
                {scan.options && (
                  <div className="px-3 py-2 border-b border-slate-700/60 bg-slate-900/40">
                    <span className="text-xs text-slate-500 uppercase tracking-wider">Arguments: </span>
                    <span className="text-xs text-amber-400 font-mono">{scan.options}</span>
                  </div>
                )}
                <RawOutputLines rawResult={scan.rawResult} />
              </div>
            ))}
          </div>
        )}

        {allHosts.length === 0 && !isScanning && viewMode !== 'raw' && viewMode !== 'history' && (
          <EmptyState />
        )}
      </div>
    </div>
  )
}

function ViewModeButton({
  active,
  onClick,
  icon,
  label,
  count,
}: {
  active: boolean
  onClick: () => void
  icon: React.ReactNode
  label: string
  count?: number
}) {
  return (
    <button
      onClick={onClick}
      className={cn(
        'flex items-center gap-1.5 px-3 py-1.5 rounded text-xs font-medium transition-colors',
        active
          ? 'bg-primary-600 text-white'
          : 'text-slate-400 hover:bg-slate-700 hover:text-white'
      )}
    >
      {icon}
      {label}
      {count !== undefined && count > 0 && (
        <span className={cn('px-1.5 py-0.5 rounded text-xs', active ? 'bg-primary-500' : 'bg-slate-600')}>
          {count}
        </span>
      )}
    </button>
  )
}

function AllHostsTable({
  hosts,
  onScanAction,
  onDeleteHost,
  isScanning
}: {
  hosts: DiscoveredHost[]
  onScanAction: (target: string, actionType: ScanActionType, port?: number) => void
  onDeleteHost: (ip: string) => void
  isScanning: boolean
}) {
  const [expandedHost, setExpandedHost] = useState<string | null>(null)

  // Fetch VM list to resolve Docker-internal IPs to localhost port mappings
  const { data: vmData } = useQuery({
    queryKey: ['vms'],
    queryFn: () => api.listVMs(),
    staleTime: 30000,
  })

  // Build lookup: ip → { containerPort → hostPort }
  const vmPortMap = useMemo<Map<string, Map<number, number>>>(() => {
    const map = new Map<string, Map<number, number>>()
    for (const vm of vmData?.vms ?? []) {
      if (!vm.ip_address) continue
      const portMap = new Map<number, number>()
      for (const p of vm.ports) {
        if (p.includes(':')) {
          const [host, container] = p.split(':').map(Number)
          portMap.set(container, host)
        } else {
          const port = Number(p)
          portMap.set(port, port)
        }
      }
      map.set(vm.ip_address, portMap)
    }
    return map
  }, [vmData])

  if (hosts.length === 0) return null

  const hostActions: ScanActionItem[] = [
    { type: 'port', label: 'Port Scan', icon: <Crosshair className="w-3 h-3" />, description: 'Scan all ports' },
    { type: 'os', label: 'OS Detection', icon: <Monitor className="w-3 h-3" />, description: 'Detect operating system' },
    { type: 'vulnerability', label: 'Vuln Scan', icon: <Shield className="w-3 h-3" />, description: 'Check for vulnerabilities' },
  ]

  const portActions: ScanActionItem[] = [
    { type: 'version', label: 'Version Detect', icon: <Info className="w-3 h-3" />, description: 'Detect service version' },
    { type: 'vulnerability', label: 'Vuln Scan', icon: <Shield className="w-3 h-3" />, description: 'Check port vulnerabilities' },
  ]

  return (
    <div className="bg-slate-800 rounded-lg">
      <div className="p-4 border-b border-slate-700">
        <h3 className="text-sm font-medium text-white">All Discovered Hosts ({hosts.length})</h3>
      </div>
      <div className="overflow-visible">
        <table className="w-full">
          <thead>
            <tr className="bg-slate-900/50">
              <th className="px-3 py-2 text-left text-xs font-medium text-slate-400 uppercase">IP</th>
              <th className="px-3 py-2 text-left text-xs font-medium text-slate-400 uppercase">MAC / Info</th>
              <th className="px-3 py-2 text-left text-xs font-medium text-slate-400 uppercase">Ports</th>
              <th className="px-3 py-2 text-left text-xs font-medium text-slate-400 uppercase">Seen</th>
              <th className="px-3 py-2 text-left text-xs font-medium text-slate-400 uppercase">Actions</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-700">
            {hosts.map((host, index) => (
              <>
                <tr key={index} className="hover:bg-slate-700/50 transition-colors">
                  <td className="px-3 py-2 text-sm text-white font-mono">
                    <div className="flex items-center gap-2">
                      <Server className="w-4 h-4 text-primary-400 flex-shrink-0" />
                      <div>
                        <div>{host.ip}</div>
                        {host.os && (
                          <div className="text-xs text-slate-400 truncate max-w-[140px]" title={host.os}>
                            {host.os.split(',')[0].trim()}
                          </div>
                        )}
                        {host.website && (
                          <a
                            href={host.website}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="text-xs text-primary-400 hover:text-primary-300 truncate block max-w-[140px]"
                            title={host.website}
                          >
                            {host.website.replace(/^https?:\/\//, '').replace(/\/$/, '')}
                          </a>
                        )}
                      </div>
                    </div>
                  </td>
                  <td className="px-3 py-2 text-xs">
                    <div className="text-slate-300 font-mono">{host.mac || '-'}</div>
                    <div className="text-slate-500 truncate max-w-[120px]">{host.vendor || host.hostname || ''}</div>
                  </td>
                  <td className="px-3 py-2 text-xs text-slate-400">
                    {host.ports && host.ports.length > 0 ? (
                      <button
                        onClick={() => setExpandedHost(expandedHost === host.ip ? null : host.ip)}
                        className="flex items-center gap-1 hover:text-white transition-colors"
                      >
                        <span className="text-primary-400 font-medium">{host.ports.length}</span> ports
                        <ChevronDown className={cn('w-3 h-3 transition-transform', expandedHost === host.ip && 'rotate-180')} />
                      </button>
                    ) : (
                      <span className="text-slate-500">No ports</span>
                    )}
                  </td>
                  <td className="px-3 py-2 text-xs text-slate-500">
                    <div>{new Date(host.lastSeen).toLocaleDateString()}</div>
                    <div className="text-slate-600">{new Date(host.lastSeen).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}</div>
                  </td>
                  <td className="px-3 py-2">
                    <div className="flex items-center gap-1">
                      <ScanActionDropdown
                        actions={hostActions}
                        onAction={(type) => onScanAction(host.ip, type)}
                        disabled={false}
                      />
                      <button
                        onClick={() => onDeleteHost(host.ip)}
                        className="p-1 rounded text-red-400/60 hover:text-red-400 hover:bg-red-500/10 transition-colors"
                        title="Delete host"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  </td>
                </tr>
                {expandedHost === host.ip && host.ports && host.ports.length > 0 && (
                  <tr key={`${index}-ports`}>
                    <td colSpan={5} className="bg-slate-900/50 px-3 py-2 max-w-0 w-full">
                      <div className="pl-6 overflow-hidden">
                        <div className="text-xs text-slate-400 mb-2">Open Ports:</div>
                        <div className="space-y-2">
                          {host.ports.map((p, i) => (
                            <div key={i} className="bg-slate-800 rounded">
                              <div className="flex items-center justify-between py-1.5 px-2 group relative">
                                <div className="flex items-center gap-3 flex-1 min-w-0">
                                  <span className="text-primary-400 font-mono font-medium flex-shrink-0">{p.port}</span>
                                  <span className={cn(
                                    'px-1.5 py-0.5 rounded text-xs flex-shrink-0',
                                    p.state === 'open' ? 'bg-green-500/20 text-green-400' : 'bg-slate-700 text-slate-400'
                                  )}>
                                    {p.state}
                                  </span>
                                  <span className="text-slate-300 text-xs truncate">{p.service}</span>
                                  {p.vulnerabilities && p.vulnerabilities.length > 0 && (
                                    <span className="flex items-center gap-1 px-1.5 py-0.5 rounded text-xs bg-red-500/20 text-red-400 flex-shrink-0">
                                      <AlertTriangle className="w-3 h-3" />
                                      {p.vulnerabilities.length} vulns
                                    </span>
                                  )}
                                </div>
                                <div className="flex items-center gap-2 flex-shrink-0 ml-2">
                                  <EndpointsDropdown endpoints={p.endpoints || []} hostIp={host.ip} port={p.port} localhostPort={vmPortMap.get(host.ip)?.get(p.port)} />
                                  {p.vulnerabilities && p.vulnerabilities.length > 0 && (
                                    <ServiceAttackButton
                                      targetIp={host.ip}
                                      targetPort={p.port}
                                      vulnerabilities={p.vulnerabilities}
                                    />
                                  )}
                                  <ScanActionDropdown
                                    actions={portActions}
                                    onAction={(type) => onScanAction(host.ip, type, p.port)}
                                    disabled={isScanning}
                                    size="sm"
                                  />
                                </div>
                              </div>
                              {p.vulnerabilities && p.vulnerabilities.length > 0 && (
                                <VulnerabilityList
                                  vulnerabilities={p.vulnerabilities}
                                  targetIp={host.ip}
                                  targetPort={p.port}
                                />
                              )}
                            </div>
                          ))}
                        </div>
                      </div>
                    </td>
                  </tr>
                )}
              </>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  )
}

function ScanActionDropdown({
  actions,
  onAction,
  disabled,
  size = 'md'
}: {
  actions: ScanActionItem[]
  onAction: (type: ScanActionType) => void
  disabled: boolean
  size?: 'sm' | 'md'
}) {
  const [isOpen, setIsOpen] = useState(false)
  const [menuPosition, setMenuPosition] = useState({ top: 0, left: 0 })
  const buttonRef = useRef<HTMLButtonElement>(null)
  const menuRef = useRef<HTMLDivElement>(null)

  useEffect(() => {
    const handleClickOutside = (event: MouseEvent) => {
      if (
        buttonRef.current &&
        !buttonRef.current.contains(event.target as Node) &&
        menuRef.current &&
        !menuRef.current.contains(event.target as Node)
      ) {
        setIsOpen(false)
      }
    }
    document.addEventListener('mousedown', handleClickOutside)
    return () => document.removeEventListener('mousedown', handleClickOutside)
  }, [])

  const handleToggle = () => {
    if (!isOpen && buttonRef.current) {
      const rect = buttonRef.current.getBoundingClientRect()
      setMenuPosition({
        top: rect.bottom + 4,
        left: rect.right - 176, // 176px = w-44
      })
    }
    setIsOpen(!isOpen)
  }

  return (
    <>
      <button
        ref={buttonRef}
        onClick={handleToggle}
        disabled={disabled}
        className={cn(
          'flex items-center gap-1 rounded transition-colors',
          size === 'sm' ? 'px-1.5 py-0.5' : 'px-2 py-1',
          disabled
            ? 'bg-slate-700/50 text-slate-500 cursor-not-allowed'
            : 'bg-primary-600/20 text-primary-400 hover:bg-primary-600/40'
        )}
      >
        <Scan className={cn(size === 'sm' ? 'w-3 h-3' : 'w-4 h-4')} />
        <ChevronDown className={cn(size === 'sm' ? 'w-2 h-2' : 'w-3 h-3', isOpen && 'rotate-180')} />
      </button>

      {isOpen && (
        <div
          ref={menuRef}
          className="fixed w-44 bg-slate-800 border border-slate-700 rounded-lg shadow-lg py-1"
          style={{
            top: menuPosition.top,
            left: menuPosition.left,
            zIndex: 9999,
          }}
        >
          {actions.map((action) => (
            <button
              key={action.type}
              onClick={() => {
                onAction(action.type)
                setIsOpen(false)
              }}
              className="w-full flex items-center gap-2 px-3 py-2 text-xs text-slate-300 hover:bg-slate-700 transition-colors"
            >
              <span className="text-primary-400">{action.icon}</span>
              <div className="text-left">
                <div className="font-medium">{action.label}</div>
                <div className="text-slate-500 text-xs">{action.description}</div>
              </div>
            </button>
          ))}
        </div>
      )}
    </>
  )
}

function CumulativeNetworkGraph({ hosts }: { hosts: DiscoveredHost[] }) {
  const [zoom, setZoom] = useState(1)
  const width = 720
  const height = 500
  const kaliX = 72
  const kaliY = height / 2
  const netCX = width * 0.56
  const netCY = height / 2

  const subnets = new Map<string, DiscoveredHost[]>()
  hosts.forEach((host) => {
    const parts = host.ip.split('.')
    const subnet = `${parts[0]}.${parts[1]}.${parts[2]}`
    if (!subnets.has(subnet)) subnets.set(subnet, [])
    subnets.get(subnet)!.push(host)
  })

  const subnetArray = Array.from(subnets.entries())

  // Calculate layout based on number of hosts
  const maxHostsInSubnet = Math.max(...subnetArray.map(([, h]) => h.length), 1)
  const subnetRadius = Math.min(190, 110 + subnetArray.length * 20)
  const hostRadius = Math.min(120, 50 + maxHostsInSubnet * 8)

  return (
    <div className="bg-slate-800 rounded-lg p-4">
      <div className="flex items-center justify-between mb-4">
        <h3 className="text-sm font-medium text-white">Network Topology ({hosts.length} hosts)</h3>
        <div className="flex items-center gap-1">
          <button
            onClick={() => setZoom(z => Math.max(0.3, parseFloat((z - 0.2).toFixed(1))))}
            className="w-7 h-7 flex items-center justify-center rounded bg-slate-700 hover:bg-slate-600 text-slate-300 text-sm font-bold transition-colors"
            title="Zoom out"
          >−</button>
          <span className="text-xs text-slate-400 w-10 text-center">{Math.round(zoom * 100)}%</span>
          <button
            onClick={() => setZoom(z => Math.min(3, parseFloat((z + 0.2).toFixed(1))))}
            className="w-7 h-7 flex items-center justify-center rounded bg-slate-700 hover:bg-slate-600 text-slate-300 text-sm font-bold transition-colors"
            title="Zoom in"
          >+</button>
          <button
            onClick={() => setZoom(1)}
            className="px-2 h-7 text-xs rounded bg-slate-700 hover:bg-slate-600 text-slate-400 transition-colors"
            title="Reset zoom"
          >Reset</button>
        </div>
      </div>
      <div className="flex justify-center overflow-auto">
        <svg
          width={width * zoom}
          height={height * zoom}
          viewBox={`0 0 ${width} ${height}`}
          className="bg-slate-900 rounded-lg"
        >
          {/* Draw subnet groups */}
          {subnetArray.map(([subnet, subnetHosts], subnetIndex) => {
            const subnetAngle = (2 * Math.PI * subnetIndex) / Math.max(subnetArray.length, 1) - Math.PI / 2
            const subnetCenterX = netCX + subnetRadius * Math.cos(subnetAngle)
            const subnetCenterY = netCY + subnetRadius * Math.sin(subnetAngle)
            const localHostRadius = Math.min(hostRadius, 40 + subnetHosts.length * 12)

            return (
              <g key={subnet}>
                {/* Kali → subnet connection line */}
                <line
                  x1={kaliX}
                  y1={kaliY}
                  x2={subnetCenterX}
                  y2={subnetCenterY}
                  stroke="#7c3aed"
                  strokeWidth="2"
                  opacity="0.35"
                />

                {/* Subnet boundary circle */}
                <circle
                  cx={subnetCenterX}
                  cy={subnetCenterY}
                  r={localHostRadius + 35}
                  fill="rgba(59, 130, 246, 0.05)"
                  stroke="#3b82f6"
                  strokeWidth="1.5"
                  strokeDasharray="8,4"
                  opacity="0.5"
                />

                {/* Subnet label */}
                <text
                  x={subnetCenterX}
                  y={subnetCenterY - localHostRadius - 42}
                  textAnchor="middle"
                  fill="#60a5fa"
                  fontSize="11"
                  fontFamily="monospace"
                  fontWeight="bold"
                >
                  {subnet}.x
                </text>
                <text
                  x={subnetCenterX}
                  y={subnetCenterY - localHostRadius - 28}
                  textAnchor="middle"
                  fill="#94a3b8"
                  fontSize="9"
                >
                  ({subnetHosts.length} hosts)
                </text>

                {/* Host nodes */}
                {subnetHosts.map((host, hostIndex) => {
                  const hostAngle = (2 * Math.PI * hostIndex) / Math.max(subnetHosts.length, 1) - Math.PI / 2
                  const hostX = subnetCenterX + localHostRadius * Math.cos(hostAngle)
                  const hostY = subnetCenterY + localHostRadius * Math.sin(hostAngle)
                  const hasOpenPorts = host.ports && host.ports.length > 0

                  return (
                    <g key={host.ip}>
                      {/* Connection to subnet center */}
                      <line
                        x1={subnetCenterX}
                        y1={subnetCenterY}
                        x2={hostX}
                        y2={hostY}
                        stroke={hasOpenPorts ? '#f59e0b' : '#22c55e'}
                        strokeWidth="1.5"
                        opacity="0.6"
                      />

                      {/* Host node */}
                      <circle
                        cx={hostX}
                        cy={hostY}
                        r="18"
                        fill="#1e293b"
                        stroke={hasOpenPorts ? '#f59e0b' : '#22c55e'}
                        strokeWidth="2.5"
                      />

                      {/* Host icon */}
                      <text
                        x={hostX}
                        y={hostY - 2}
                        textAnchor="middle"
                        fill={hasOpenPorts ? '#f59e0b' : '#22c55e'}
                        fontSize="10"
                      >
                        🖥️
                      </text>

                      {/* Port count badge */}
                      {hasOpenPorts && (
                        <>
                          <circle
                            cx={hostX + 12}
                            cy={hostY - 12}
                            r="8"
                            fill="#dc2626"
                          />
                          <text
                            x={hostX + 12}
                            y={hostY - 9}
                            textAnchor="middle"
                            fill="white"
                            fontSize="8"
                            fontWeight="bold"
                          >
                            {host.ports!.length}
                          </text>
                        </>
                      )}

                      {/* Full IP label */}
                      <rect
                        x={hostX - 38}
                        y={hostY + 20}
                        width="76"
                        height="16"
                        rx="4"
                        fill="#0f172a"
                        stroke="#334155"
                        strokeWidth="1"
                      />
                      <text
                        x={hostX}
                        y={hostY + 31}
                        textAnchor="middle"
                        fill="#e2e8f0"
                        fontSize="9"
                        fontFamily="monospace"
                        fontWeight="500"
                      >
                        {host.ip}
                      </text>
                    </g>
                  )
                })}

                {/* Small subnet router icon */}
                <circle
                  cx={subnetCenterX}
                  cy={subnetCenterY}
                  r="12"
                  fill="#3b82f6"
                  stroke="#60a5fa"
                  strokeWidth="2"
                />
                <text
                  x={subnetCenterX}
                  y={subnetCenterY + 4}
                  textAnchor="middle"
                  fill="white"
                  fontSize="10"
                >
                  ⚡
                </text>
              </g>
            )
          })}

          {/* Kali scanner node — pinned to the left */}
          <g>
            <circle cx={kaliX} cy={kaliY} r="28" fill="#7c3aed" stroke="#a78bfa" strokeWidth="3" />
            <text x={kaliX} y={kaliY - 5} textAnchor="middle" fill="white" fontSize="9" fontWeight="bold">
              Kali
            </text>
            <text x={kaliX} y={kaliY + 8} textAnchor="middle" fill="#c4b5fd" fontSize="8">
              scanner
            </text>
          </g>

          {/* Legend */}
          <g transform={`translate(15, ${height - 60})`}>
            <rect x="0" y="0" width="240" height="55" rx="6" fill="#0f172a" stroke="#334155" strokeWidth="1" />
            <circle cx="15" cy="15" r="7" fill="#7c3aed" />
            <text x="28" y="19" fill="#94a3b8" fontSize="9">Kali Scanner</text>

            <circle cx="110" cy="15" r="7" fill="#1e293b" stroke="#22c55e" strokeWidth="2" />
            <text x="123" y="19" fill="#94a3b8" fontSize="9">Host (no ports)</text>

            <circle cx="15" cy="40" r="7" fill="#1e293b" stroke="#f59e0b" strokeWidth="2" />
            <text x="28" y="44" fill="#94a3b8" fontSize="9">Open ports</text>

            <circle cx="110" cy="40" r="7" fill="#1e293b" stroke="#ef4444" strokeWidth="2" />
            <text x="123" y="44" fill="#94a3b8" fontSize="9">Vulnerabilities</text>
          </g>
        </svg>
      </div>
    </div>
  )
}

function getLineClass(line: string): string {
  const l = line.toLowerCase()
  if (/\b(\d{1,3}\.){3}\d{1,3}\b/.test(line) && (l.includes('open') || l.includes('nmap scan report'))) return 'text-cyan-400'
  if (l.includes('open')) return 'text-green-400'
  if (l.includes('cve-')) return 'text-red-400'
  if (l.includes('error') || l.includes('failed') || l.includes('exception')) return 'text-red-400'
  if (l.includes('warning') || l.includes('warn')) return 'text-yellow-400'
  if (l.startsWith('[*]') || l.startsWith('[+]')) return 'text-primary-400'
  if (l.startsWith('[-]') || l.startsWith('[!]')) return 'text-orange-400'
  if (l.startsWith('#') || l.startsWith('//')) return 'text-slate-500'
  return 'text-slate-300'
}

function RawOutputLines({ rawResult, maxHeight = 'max-h-80' }: { rawResult: unknown; maxHeight?: string }) {
  // Unwrap NyxStrike result dict if needed — prefer the plain `.output` string
  let text: string
  if (typeof rawResult === 'string') {
    text = rawResult
  } else if (rawResult && typeof (rawResult as Record<string, unknown>).output === 'string') {
    text = (rawResult as { output: string }).output
  } else if (rawResult != null) {
    text = JSON.stringify(rawResult, null, 2)
  } else {
    text = ''
  }
  const lines = text ? text.split('\n') : []

  if (!lines.length || (lines.length === 1 && !lines[0])) {
    return <div className="px-3 py-3 text-xs text-slate-500 font-mono">No output</div>
  }

  return (
    <div className={`${maxHeight} overflow-y-auto font-mono text-xs`}>
      <table className="w-full border-collapse">
        <tbody>
          {lines.map((line, i) => (
            <tr key={i} className="hover:bg-slate-700/20 group">
              <td className="pl-3 pr-2 py-px text-right text-slate-600 select-none w-10 flex-shrink-0 align-top group-hover:text-slate-500">
                {i + 1}
              </td>
              <td className={`pr-3 py-px whitespace-pre-wrap break-all align-top ${getLineClass(line)}`}>
                {line || ' '}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

function ScanHistoryView({ scans }: { scans: ScanRecord[] }) {
  const [expandedRaw, setExpandedRaw] = useState<string | null>(null)

  if (scans.length === 0) {
    return <div className="text-center text-slate-500 py-8">No scan history yet</div>
  }

  return (
    <div className="space-y-3">
      {scans.map((scan) => (
        <div key={scan.id} className="bg-slate-800 rounded-lg p-3">
          <div className="flex items-start justify-between mb-2">
            <div>
              <h4 className="text-sm font-medium text-white">{scan.taskName}</h4>
              <p className="text-xs text-slate-500">{scan.target}</p>
            </div>
            <span className={cn('px-2 py-0.5 rounded text-xs', scan.status === 'completed' ? 'bg-green-500/20 text-green-400' : 'bg-red-500/20 text-red-400')}>
              {scan.status}
            </span>
          </div>
          <div className="flex items-center justify-between text-xs">
            <div className="flex items-center gap-1 text-slate-400">
              <Clock className="w-3 h-3" />
              {new Date(scan.completedAt).toLocaleString()}
            </div>
            <div className="flex items-center gap-3 text-slate-400">
              <span><span className="text-white font-medium">{scan.hostsFound}</span> hosts</span>
              {!!scan.rawResult && (
                <button
                  onClick={() => setExpandedRaw(expandedRaw === scan.id ? null : scan.id)}
                  className="flex items-center gap-1 text-primary-400 hover:text-primary-300 transition-colors"
                >
                  <Monitor className="w-3 h-3" />
                  {expandedRaw === scan.id ? 'Hide raw' : 'Raw output'}
                </button>
              )}
            </div>
          </div>
          {expandedRaw === scan.id && !!scan.rawResult && (
            <div className="mt-2 bg-slate-900 rounded overflow-hidden">
              {scan.options && (
                <div className="px-3 py-1.5 border-b border-slate-700/60">
                  <span className="text-xs text-slate-500 uppercase tracking-wider">Arguments: </span>
                  <span className="text-xs text-amber-400 font-mono">{scan.options}</span>
                </div>
              )}
              <RawOutputLines rawResult={scan.rawResult} maxHeight="max-h-64" />
            </div>
          )}
        </div>
      ))}
    </div>
  )
}

function EndpointsDropdown({ endpoints, hostIp, port, localhostPort }: { endpoints: Endpoint[]; hostIp: string; port: number; localhostPort?: number }) {
  const [isOpen, setIsOpen] = useState(false)
  const ref = useRef<HTMLDivElement>(null)

  useEffect(() => {
    const handler = (e: MouseEvent) => {
      if (ref.current && !ref.current.contains(e.target as Node)) setIsOpen(false)
    }
    document.addEventListener('mousedown', handler)
    return () => document.removeEventListener('mousedown', handler)
  }, [])

  if (!endpoints || endpoints.length === 0) return null

  // If this target is a known VM with a host port mapping, use localhost
  const resolvedHost = localhostPort ? 'localhost' : hostIp
  const resolvedPort = localhostPort ?? port
  const scheme = resolvedPort === 443 || resolvedPort === 8443 ? 'https' : 'http'
  const portSuffix = (scheme === 'http' && resolvedPort === 80) || (scheme === 'https' && resolvedPort === 443) ? '' : `:${resolvedPort}`
  const baseUrl = `${scheme}://${resolvedHost}${portSuffix}`
  const isDockerInternal = !localhostPort && hostIp.startsWith('172.')

  return (
    <div ref={ref} className="relative">
      <button
        onClick={() => setIsOpen(!isOpen)}
        className="flex items-center gap-1 px-1.5 py-0.5 rounded text-xs bg-blue-500/20 text-blue-400 hover:bg-blue-500/30 transition-colors flex-shrink-0"
        title={`${endpoints.length} discovered endpoints`}
      >
        <ExternalLink className="w-3 h-3" />
        {endpoints.length} endpoint{endpoints.length !== 1 ? 's' : ''}
        <ChevronDown className={cn('w-2.5 h-2.5 transition-transform', isOpen && 'rotate-180')} />
      </button>
      {isOpen && (
        <div className="absolute z-50 right-0 mt-1 w-96 bg-slate-800 border border-slate-600 rounded-lg shadow-xl overflow-hidden">
          <div className="px-3 py-2 border-b border-slate-700 text-xs font-medium flex items-center justify-between gap-2">
            <span className="text-slate-400">Discovered Endpoints ({endpoints.length})</span>
            <span className="font-mono text-xs text-slate-500 shrink-0">{baseUrl}</span>
          </div>
          {isDockerInternal && (
            <div className="px-3 py-1.5 bg-yellow-500/10 border-b border-yellow-500/20 text-xs text-yellow-400 flex items-center gap-1">
              <AlertTriangle className="w-3 h-3 flex-shrink-0" />
              Docker-internal IP — not reachable from host browser
            </div>
          )}
          <div className="max-h-56 overflow-y-auto">
            {endpoints.map((ep, i) => (
              <a
                key={i}
                href={`${baseUrl}${ep.path}`}
                target="_blank"
                rel="noopener noreferrer"
                className="flex items-start gap-2 px-3 py-2 hover:bg-slate-700 transition-colors border-b border-slate-700/50 last:border-0 group"
              >
                <ExternalLink className="w-3 h-3 text-blue-400 flex-shrink-0 mt-0.5 opacity-60 group-hover:opacity-100" />
                <div className="min-w-0 flex-1">
                  <div className="font-mono text-xs text-blue-400 group-hover:text-blue-300 break-all">{ep.path}</div>
                  {ep.description && (
                    <div className="text-xs text-slate-500 mt-0.5 truncate">{ep.description}</div>
                  )}
                </div>
              </a>
            ))}
          </div>
        </div>
      )}
    </div>
  )
}

function StatusBanner({ status, error }: { status: string; error?: string | null }) {
  const config = {
    pending: { icon: <Loader2 className="w-4 h-4 animate-spin" />, bg: 'bg-yellow-500/10 border-yellow-500/20', text: 'text-yellow-400', message: 'Pending...' },
    running: { icon: <Loader2 className="w-4 h-4 animate-spin" />, bg: 'bg-blue-500/10 border-blue-500/20', text: 'text-blue-400', message: 'Scanning...' },
    completed: { icon: <CheckCircle className="w-4 h-4" />, bg: 'bg-green-500/10 border-green-500/20', text: 'text-green-400', message: 'Completed' },
    failed: { icon: <XCircle className="w-4 h-4" />, bg: 'bg-red-500/10 border-red-500/20', text: 'text-red-400', message: error || 'Failed' },
  }
  const current = config[status as keyof typeof config] || config.pending

  return (
    <div className={`flex items-center gap-2 p-3 rounded-lg border ${current.bg}`}>
      <div className={current.text}>{current.icon}</div>
      <span className={`text-sm font-medium ${current.text}`}>{current.message}</span>
    </div>
  )
}

// Get severity color based on CVSS score
function getSeverityColor(score: number | null | undefined): { bg: string; text: string; label: string } {
  const s = score ?? 0
  if (s >= 9.0) return { bg: 'bg-red-600/20', text: 'text-red-400', label: 'Critical' }
  if (s >= 7.0) return { bg: 'bg-orange-500/20', text: 'text-orange-400', label: 'High' }
  if (s >= 4.0) return { bg: 'bg-yellow-500/20', text: 'text-yellow-400', label: 'Medium' }
  return { bg: 'bg-blue-500/20', text: 'text-blue-400', label: 'Low' }
}

function ServiceAttackButton({
  targetIp,
  targetPort,
  vulnerabilities,
}: {
  targetIp: string
  targetPort: number
  vulnerabilities: Vulnerability[]
}) {
  const [attacking, setAttacking] = useState(false)
  const { addTaskId } = useScanStore()
  const { setShowScanResults } = useAppStore()
  const { msfModuleMap } = useMsfModuleStore()

  const cves = vulnerabilities
    .filter((v) => v.id.startsWith('CVE-'))
    .sort((a, b) => b.score - a.score)

  // Only show button if at least one CVE has a confirmed Metasploit module
  const exploitableCves = cves.filter((v) => typeof msfModuleMap[v.id] === 'string')
  if (exploitableCves.length === 0) return null

  const topCve = exploitableCves[0]
  const topModule = msfModuleMap[topCve.id] as string

  const handleServiceAttack = async () => {
    setAttacking(true)
    try {
      const response = await api.startCveAttack({
        cve_id: topCve.id,
        target_ip: targetIp,
        target_port: targetPort,
        cvss_score: topCve.score,
        module: topModule,
      })
      addTaskId(response.task_id)
      setShowScanResults(true)
    } catch (err) {
      console.error('Attack failed:', err)
    } finally {
      setAttacking(false)
    }
  }

  return (
    <button
      onClick={handleServiceAttack}
      disabled={attacking}
      title={`Exploit ${topCve.id} via ${topModule}`}
      className={cn(
        'flex items-center gap-1 px-2 py-0.5 rounded text-xs font-medium transition-colors flex-shrink-0',
        attacking
          ? 'bg-orange-600/30 text-orange-300 cursor-wait'
          : 'bg-orange-600/20 text-orange-400 hover:bg-orange-600/40'
      )}
    >
      {attacking ? (
        <Loader2 className="w-3 h-3 animate-spin" />
      ) : (
        <Zap className="w-3 h-3" />
      )}
      {attacking ? 'Exploiting...' : 'Exploit'}
    </button>
  )
}

function VulnerabilityList({
  vulnerabilities,
  targetIp,
  targetPort
}: {
  vulnerabilities: Vulnerability[]
  targetIp: string
  targetPort: number
}) {
  const [showAll, setShowAll] = useState(false)
  const [attackingCve, setAttackingCve] = useState<string | null>(null)
  const { addTaskId } = useScanStore()
  const { setShowScanResults } = useAppStore()
  const { msfModuleMap, setMsfModules } = useMsfModuleStore()

  // Filter to show only CVE entries (not github exploits) and sort by score
  const cveVulns = vulnerabilities
    .filter((v) => v.id.startsWith('CVE-'))
    .sort((a, b) => b.score - a.score)

  // Get unique CVEs (sometimes duplicates)
  const uniqueCves = cveVulns.filter(
    (v, i, arr) => arr.findIndex((x) => x.id === v.id) === i
  )

  // Trigger MSF module check for CVEs not yet in cache
  useEffect(() => {
    const unchecked = uniqueCves
      .map((v) => v.id)
      .filter((id) => !(id in msfModuleMap))
    if (unchecked.length === 0) return

    // Mark as "checking" (undefined stays until results arrive — but we need to
    // prevent duplicate requests if this effect re-fires)
    const placeholder: Record<string, undefined> = {}
    unchecked.forEach((id) => { placeholder[id] = undefined })
    // Optimistically mark as pending so re-renders don't re-trigger
    setMsfModules(placeholder as unknown as Record<string, string | null>)

    api.checkMsfBulk(unchecked)
      .then(({ results }) => setMsfModules(results))
      .catch(() => {
        // On error mark as null (no module) to avoid infinite retry
        const fallback: Record<string, null> = {}
        unchecked.forEach((id) => { fallback[id] = null })
        setMsfModules(fallback)
      })
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [uniqueCves.map((v) => v.id).join(',')])

  const displayedVulns = showAll ? uniqueCves : uniqueCves.slice(0, 3)
  const hasMore = uniqueCves.length > 3

  const handleAttack = async (cveId: string, score: number, module?: string | null) => {
    setAttackingCve(cveId)
    try {
      const response = await api.startCveAttack({
        cve_id: cveId,
        target_ip: targetIp,
        target_port: targetPort,
        cvss_score: score,
        ...(module ? { module } : {}),
      })
      addTaskId(response.task_id)
      setShowScanResults(true)
    } catch (error) {
      console.error('Exploit attempt failed:', error)
    } finally {
      setAttackingCve(null)
    }
  }

  if (uniqueCves.length === 0) {
    return (
      <div className="px-3 py-2 bg-slate-900/50 border-t border-slate-700">
        <p className="text-xs text-slate-500">No CVEs found (only exploit references)</p>
      </div>
    )
  }

  return (
    <div className="bg-slate-900/50 border-t border-slate-700">
      <div className="px-3 py-2 flex items-center gap-2">
        <span className="text-xs text-slate-400 font-medium">
          Vulnerabilities ({uniqueCves.length} CVEs)
        </span>
        {uniqueCves.filter((v) => v.score >= 9.0).length > 0 && (
          <span className="px-1.5 py-0.5 rounded text-xs bg-red-600/20 text-red-400">
            {uniqueCves.filter((v) => v.score >= 9.0).length} Critical
          </span>
        )}
        {uniqueCves.filter((v) => v.score >= 7.0 && v.score < 9.0).length > 0 && (
          <span className="px-1.5 py-0.5 rounded text-xs bg-orange-500/20 text-orange-400">
            {uniqueCves.filter((v) => v.score >= 7.0 && v.score < 9.0).length} High
          </span>
        )}
      </div>
      <div className="px-3 pb-2 space-y-1 flex flex-col items-start">
        {displayedVulns.map((vuln) => {
          const severity = getSeverityColor(vuln.score)
          const isAttacking = attackingCve === vuln.id
          const moduleStatus = msfModuleMap[vuln.id]
          // undefined = still checking, null = no module found, string = module path
          const isChecking = !(vuln.id in msfModuleMap)
          const hasModule = typeof moduleStatus === 'string'

          return (
            <div
              key={vuln.id}
              className="inline-flex items-center gap-1.5 py-1 px-1.5 rounded bg-slate-800 hover:bg-slate-700 transition-colors group"
            >
              <span className={cn('py-0.5 rounded text-xs font-medium flex-shrink-0 w-9 text-center', severity.bg, severity.text)}>
                {vuln.score > 0 ? vuln.score.toFixed(1) : 'N/A'}
              </span>
              <a
                href={`https://nvd.nist.gov/vuln/detail/${vuln.id}`}
                target="_blank"
                rel="noopener noreferrer"
                className="text-xs text-white font-mono hover:text-primary-400 transition-colors flex-shrink-0 w-32"
              >
                {vuln.id}
              </a>
              {vuln.isExploit && (
                <span className="px-1 py-0.5 rounded text-xs bg-purple-500/20 text-purple-400 flex-shrink-0">
                  EXPLOIT
                </span>
              )}
              <div className="flex items-center gap-1 flex-shrink-0">
                {isChecking ? (
                  /* Still looking up MSF module */
                  <span title="Checking for Metasploit module…" className="p-1">
                    <Loader2 className="w-3.5 h-3.5 text-slate-500 animate-spin" />
                  </span>
                ) : hasModule ? (
                  /* Metasploit module found — show attack button */
                  <button
                    onClick={() => handleAttack(vuln.id, vuln.score, moduleStatus)}
                    disabled={isAttacking}
                    className={cn(
                      'p-1 rounded transition-colors',
                      isAttacking
                        ? 'bg-red-500/20 text-red-400 cursor-not-allowed'
                        : 'text-red-400 hover:bg-red-500/20'
                    )}
                    title={`Exploit with ${moduleStatus}`}
                  >
                    {isAttacking ? (
                      <Loader2 className="w-3.5 h-3.5 animate-spin" />
                    ) : (
                      <Zap className="w-3.5 h-3.5" />
                    )}
                  </button>
                ) : (
                  /* No Metasploit module — NVD link only */
                  <a
                    href={`https://nvd.nist.gov/vuln/detail/${vuln.id}`}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="p-1 rounded hover:bg-slate-600 transition-colors"
                    title="No Metasploit module — view on NVD"
                  >
                    <ExternalLink className="w-3 h-3 text-slate-500 group-hover:text-primary-400 transition-colors" />
                  </a>
                )}
              </div>
            </div>
          )
        })}
        {hasMore && (
          <button
            onClick={() => setShowAll(!showAll)}
            className="w-full py-1 text-xs text-primary-400 hover:text-primary-300 transition-colors"
          >
            {showAll ? 'Show less' : `Show ${uniqueCves.length - 3} more CVEs`}
          </button>
        )}
      </div>
    </div>
  )
}

function EmptyState() {
  return (
    <div className="flex flex-col items-center justify-center h-48 text-center">
      <div className="w-14 h-14 bg-slate-700 rounded-full flex items-center justify-center mb-3">
        <Target className="w-7 h-7 text-slate-400" />
      </div>
      <h3 className="text-base font-medium text-white mb-1">No Hosts Discovered</h3>
      <p className="text-slate-400 text-sm max-w-xs">Start a scan to discover hosts.</p>
    </div>
  )
}
