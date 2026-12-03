'use client'

import { useState, useRef } from 'react'
import {
  Plus,
  ChevronLeft,
  Target,
  Activity,
  ListTodo,
  Play,
  Loader2,
  CheckCircle,
  XCircle,
  AlertCircle,
  Settings,
  Trash2,
  Monitor,
  Server,
  Power,
  ExternalLink,
  Upload,
  CheckCircle2,
  Sun,
  Moon,
} from 'lucide-react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { useAppStore, useScanStore, useNotificationStore, useThemeStore } from '@/lib/store'
import { api, type VMInfo, type VMImportResponse, type ToolInfo } from '@/lib/api'
import { cn } from '@/lib/utils'

interface SidebarProps {
  isOpen: boolean
  onToggle: () => void
}

export function Sidebar({ isOpen, onToggle }: SidebarProps) {
  const { activeTab, setActiveTab } = useAppStore()
  const { notifications } = useNotificationStore()
  const unseenCount = notifications.filter((n) => !n.seen).length

  const tabs = [
    { id: 'status' as const, icon: Activity, label: 'Status' },
    { id: 'scan' as const, icon: Target, label: 'Tools' },
    { id: 'vms' as const, icon: Monitor, label: 'Machines' },
    { id: 'tasks' as const, icon: ListTodo, label: unseenCount > 0 ? `Tasks (${unseenCount})` : 'Tasks' },
    { id: 'settings' as const, icon: Settings, label: 'Settings' },
  ]

  return (
    <aside
      className={cn(
        'bg-dark-300 border-r border-slate-700 transition-all duration-300 flex flex-col',
        isOpen ? 'w-72' : 'w-0 overflow-hidden'
      )}
    >
      <div className="flex border-b border-slate-700">
        {tabs.map((tab) => (
          <button
            key={tab.id}
            onClick={() => setActiveTab(tab.id)}
            className={cn(
              'flex-1 py-3 px-2 text-xs font-medium transition-colors',
              activeTab === tab.id
                ? 'bg-slate-700 text-white border-b-2 border-primary-500'
                : 'text-slate-400 hover:bg-slate-800 hover:text-white'
            )}
          >
            <tab.icon className="w-4 h-4 mx-auto mb-1" />
            {tab.label}
          </button>
        ))}
      </div>

      <div className="flex-1 overflow-y-auto">
        {activeTab === 'status' && <StatusTab />}
        {activeTab === 'scan' && <ScanTab />}
        {activeTab === 'vms' && <TrainingVMsTab />}
        {activeTab === 'tasks' && <TasksTab />}
        {activeTab === 'settings' && <SettingsTab />}
      </div>

      <button
        onClick={onToggle}
        className="p-3 border-t border-slate-700 flex items-center justify-center hover:bg-slate-800 transition-colors"
      >
        <ChevronLeft className="w-5 h-5 text-slate-400" />
      </button>
    </aside>
  )
}

function StatusTab() {
  const { data: health, isLoading } = useQuery({
    queryKey: ['health-detailed'],
    queryFn: () => api.getDetailedHealth(),
    refetchInterval: 10000,
  })

  const { data: kaliStatus, isLoading: kaliLoading } = useQuery({
    queryKey: ['kali-status'],
    queryFn: () => api.getKaliStatus(),
    refetchInterval: 30000,
  })

  const { data: mcpStatus, isLoading: mcpLoading } = useQuery({
    queryKey: ['mcp-status'],
    queryFn: () => api.getMCPStatus(),
    refetchInterval: 30000,
  })

  return (
    <div className="p-4 space-y-4">
      <h3 className="text-sm font-semibold text-white">System Status</h3>

      {isLoading ? (
        <div className="flex items-center gap-2 text-slate-400">
          <Loader2 className="w-4 h-4 animate-spin" />
          <span>Loading...</span>
        </div>
      ) : (
        <div className="space-y-3">
          <StatusItem
            label="Backend"
            status={(health as any)?.status === 'healthy' ? 'healthy' : 'warning'}
            detail={(health as any)?.status || 'Unknown'}
          />
          <StatusItem
            label="Kali Linux"
            status={kaliLoading ? 'warning' : kaliStatus?.ready ? 'healthy' : 'error'}
            detail={kaliLoading ? 'Checking...' : kaliStatus?.ready ? 'Ready' : 'Not available'}
          />
          <StatusItem
            label="NyxStrike Tools"
            status={mcpLoading ? 'warning' : mcpStatus?.healthy ? 'healthy' : 'error'}
            detail={mcpLoading ? 'Checking...' : mcpStatus?.healthy ? `${mcpStatus.tool_count} tools` : 'Unavailable'}
            href={process.env.NEXT_PUBLIC_NYXSTRIKE_URL || 'http://localhost:8888'}
          />
        </div>
      )}
    </div>
  )
}

function StatusItem({ label, status, detail, href }: { label: string; status: 'healthy' | 'warning' | 'error'; detail: string; href?: string }) {
  const icons = {
    healthy: <CheckCircle className="w-4 h-4 text-green-400" />,
    warning: <AlertCircle className="w-4 h-4 text-yellow-400" />,
    error: <XCircle className="w-4 h-4 text-red-400" />,
  }

  return (
    <div className="flex items-center justify-between p-3 bg-slate-800 rounded-lg">
      <div className="flex items-center gap-2">
        {icons[status]}
        {href ? (
          <a href={href} target="_blank" rel="noopener noreferrer" className="text-sm text-primary-400 hover:text-primary-300 underline underline-offset-2 transition-colors">
            {label}
          </a>
        ) : (
          <span className="text-sm text-white">{label}</span>
        )}
      </div>
      <span className="text-xs text-slate-400">{detail}</span>
    </div>
  )
}

function ScanTab() {
  const { target, scanType, activeTaskIds, addTaskId, setTarget, setScanType } = useScanStore()
  const isScanning = activeTaskIds.length > 0
  const { setShowScanResults } = useAppStore()
  const [targetType, setTargetType] = useState<'lan' | 'ip' | 'url'>('ip')
  const [lanSubnet, setLanSubnet] = useState('')

  const { data: kaliStatus, isLoading: kaliLoading } = useQuery({
    queryKey: ['kali-status'],
    queryFn: () => api.getKaliStatus(),
    refetchInterval: 30000,
  })

  const kaliReady = kaliStatus?.ready ?? false

  const arpScanMutation = useMutation({
    mutationFn: () => api.startArpScan(lanSubnet.trim() || undefined),
    onSuccess: (data) => {
      addTaskId(data.task_id)
      setShowScanResults(true)
    },
  })

  const nmapScanMutation = useMutation({
    mutationFn: () => api.startNmapScan({ target, options: scanType }),
    onSuccess: (data) => {
      addTaskId(data.task_id)
      setShowScanResults(true)
    },
  })

  const scanTypes = [
    { value: 'quick', label: 'Quick Scan (Fast, common ports)' },
    { value: 'full', label: 'Full Scan (All 65535 ports)' },
    { value: 'stealth', label: 'Stealth Scan (SYN stealth)' },
    { value: 'version', label: 'Version Detection' },
    { value: 'os_detection', label: 'OS Detection' },
    { value: 'aggressive', label: 'Aggressive Scan' },
    { value: 'vulnerability', label: 'Vulnerability Scan' },
  ]

  const handleStartScan = () => {
    if (targetType === 'lan') {
      arpScanMutation.mutate()
    } else {
      nmapScanMutation.mutate()
    }
  }

  const isPending = arpScanMutation.isPending || nmapScanMutation.isPending
  const isError = arpScanMutation.isError || nmapScanMutation.isError
  const error = arpScanMutation.error || nmapScanMutation.error

  return (
    <div className="p-4 space-y-4">
      <h3 className="text-sm font-semibold text-white">Network Scanner</h3>

      {kaliLoading ? (
        <div className="flex items-center gap-2 text-slate-400 text-xs">
          <Loader2 className="w-3 h-3 animate-spin" />
          <span>Checking scanner...</span>
        </div>
      ) : kaliReady ? (
        <div className="flex items-center gap-2 text-green-400 text-xs">
          <CheckCircle className="w-3 h-3" />
          <span>Kali Scanner: Ready</span>
        </div>
      ) : (
        <div className="flex items-center gap-2 text-yellow-400 text-xs">
          <AlertCircle className="w-3 h-3" />
          <span>Kali Scanner: Not available</span>
        </div>
      )}

      <div className="space-y-2">
        <label className="text-xs text-slate-400">Target Type</label>
        <div className="flex gap-2">
          {[
            { value: 'lan', label: 'LAN' },
            { value: 'ip', label: 'IP' },
            { value: 'url', label: 'URL' },
          ].map((option) => (
            <button
              key={option.value}
              onClick={() => setTargetType(option.value as 'lan' | 'ip' | 'url')}
              disabled={!kaliReady}
              className={cn(
                'flex-1 py-2 px-3 rounded text-xs font-medium transition-colors',
                targetType === option.value ? 'bg-primary-600 text-white' : 'bg-slate-700 text-slate-300 hover:bg-slate-600',
                !kaliReady && 'opacity-50 cursor-not-allowed'
              )}
            >
              {option.label}
            </button>
          ))}
        </div>
      </div>

      {targetType !== 'lan' && (
        <div className="space-y-2">
          <label className="text-xs text-slate-400">{targetType === 'ip' ? 'IP Address' : 'URL'}</label>
          <input
            type="text"
            value={target}
            onChange={(e) => setTarget(e.target.value)}
            placeholder={targetType === 'ip' ? '192.168.1.100' : 'https://example.com'}
            disabled={!kaliReady}
            className="w-full bg-slate-800 border border-slate-600 rounded px-3 py-2 text-sm text-white placeholder-slate-500 focus:outline-none focus:ring-2 focus:ring-primary-500 disabled:opacity-50"
          />
        </div>
      )}

      {targetType !== 'lan' && (
        <div className="space-y-2">
          <label className="text-xs text-slate-400">Scan Type</label>
          <select
            value={scanType}
            onChange={(e) => setScanType(e.target.value)}
            disabled={!kaliReady}
            className="w-full bg-slate-800 border border-slate-600 rounded px-3 py-2 text-sm text-white focus:outline-none focus:ring-2 focus:ring-primary-500 disabled:opacity-50"
          >
            {scanTypes.map((type) => (
              <option key={type.value} value={type.value}>{type.label}</option>
            ))}
          </select>
        </div>
      )}

      {targetType === 'lan' && (
        <div className="space-y-2">
          <label className="text-xs text-slate-400">Subnet (optional)</label>
          <input
            type="text"
            value={lanSubnet}
            onChange={(e) => setLanSubnet(e.target.value)}
            placeholder="192.168.1.0/24  (leave blank for Docker)"
            disabled={!kaliReady}
            className="w-full bg-slate-800 border border-slate-600 rounded px-3 py-2 text-sm text-white placeholder-slate-500 focus:outline-none focus:ring-2 focus:ring-primary-500 disabled:opacity-50"
          />
          <p className="text-xs text-slate-500">
            {lanSubnet.trim()
              ? 'nmap ping scan — discovers hosts across the Docker bridge (Windows LAN).'
              : 'ARP scan — discovers Docker containers on the internal network.'}
          </p>
        </div>
      )}

      <button
        onClick={handleStartScan}
        disabled={(!target && targetType !== 'lan') || isPending || !kaliReady}
        className="w-full flex items-center justify-center gap-2 py-3 rounded-lg font-medium transition-colors bg-green-600 hover:bg-green-700 text-white disabled:bg-slate-700 disabled:text-slate-400"
      >
        {isPending ? (
          <><Loader2 className="w-5 h-5 animate-spin" />Starting...</>
        ) : (
          <><Play className="w-5 h-5" />Start Scan{isScanning ? ` (${activeTaskIds.length} running)` : ''}</>
        )}
      </button>

      {isError && <p className="text-xs text-red-400">Error: {(error as Error).message}</p>}

      <ToolExecutionPanel addTaskId={addTaskId} />
    </div>
  )
}

function ToolExecutionPanel({ addTaskId }: { addTaskId: (id: string) => void }) {
  const { setShowScanResults } = useAppStore()
  const [selectedTool, setSelectedTool] = useState<ToolInfo | null>(null)
  const [toolTarget, setToolTarget] = useState('')
  const [toolArgs, setToolArgs] = useState<Record<string, string>>({})
  const [tooltipVisible, setTooltipVisible] = useState(false)

  const { data: toolsData, isLoading: toolsLoading } = useQuery({
    queryKey: ['tools-list'],
    queryFn: () => api.getTools(),
  })

  const executeMutation = useMutation({
    mutationFn: () => {
      const params: Record<string, string> = { ...toolArgs }
      if (toolTarget) params.target = toolTarget
      return api.executeTool(selectedTool!.name, params)
    },
    onSuccess: (data) => {
      addTaskId(data.task_id)
      setShowScanResults(true)
    },
  })

  const tools = toolsData?.tools || []
  const grouped = tools.reduce<Record<string, ToolInfo[]>>((acc, t) => {
    const cat = t.category || 'Other'
    if (!acc[cat]) acc[cat] = []
    acc[cat].push(t)
    return acc
  }, {})
  const categories = Object.keys(grouped).sort()

  const handleToolChange = (name: string) => {
    const tool = tools.find((t) => t.name === name) || null
    setSelectedTool(tool)
    setToolArgs({})
    setToolTarget('')
    setTooltipVisible(false)
  }

  const nonTargetParams = selectedTool?.params.filter((p) => p.name !== 'target') || []

  return (
    <div className="pt-4 border-t border-slate-700 space-y-4">
      <h3 className="text-sm font-semibold text-white">Tool Execution</h3>

      {toolsLoading ? (
        <div className="flex items-center gap-2 text-slate-400 text-sm">
          <Loader2 className="w-4 h-4 animate-spin" /><span>Loading tools…</span>
        </div>
      ) : (
        <>
          <div className="space-y-2">
            <label className="text-xs text-slate-400">Tool</label>
            <div className="relative">
              <select
                value={selectedTool?.name || ''}
                onChange={(e) => handleToolChange(e.target.value)}
                className="w-full bg-slate-800 border border-slate-600 rounded px-3 py-2 text-sm text-white focus:outline-none focus:ring-2 focus:ring-primary-500"
              >
                <option value="">Select a tool…</option>
                {categories.map((cat) => (
                  <optgroup key={cat} label={cat}>
                    {grouped[cat].map((t) => (
                      <option key={t.name} value={t.name}>{t.name}</option>
                    ))}
                  </optgroup>
                ))}
              </select>

              {selectedTool && (
                <span
                  onMouseEnter={() => setTooltipVisible(true)}
                  onMouseLeave={() => setTooltipVisible(false)}
                  className="absolute -top-2 -right-2 w-4 h-4 rounded-full bg-slate-600 hover:bg-primary-500 text-white text-[9px] font-bold flex items-center justify-center cursor-default z-10 select-none leading-none transition-colors"
                >
                  ?
                </span>
              )}

              {tooltipVisible && selectedTool && (
                <div
                  onMouseEnter={() => setTooltipVisible(true)}
                  onMouseLeave={() => setTooltipVisible(false)}
                  className="absolute left-0 top-full mt-1 z-20 p-2 bg-slate-900 border border-slate-600 rounded text-xs text-slate-300 shadow-lg w-full"
                >
                  {selectedTool.description}
                </div>
              )}
            </div>
          </div>

          {selectedTool && (
            <div className="space-y-2">
              <label className="text-xs text-slate-400">Target</label>
              <input
                type="text"
                value={toolTarget}
                onChange={(e) => setToolTarget(e.target.value)}
                placeholder="IP address / host / URL"
                className="w-full bg-slate-800 border border-slate-600 rounded px-3 py-2 text-sm text-white placeholder-slate-500 focus:outline-none focus:ring-2 focus:ring-primary-500"
              />
            </div>
          )}

          {nonTargetParams.map((param) => (
            <div key={param.name} className="space-y-2">
              <label className="text-xs text-slate-400">
                {param.name}{param.required && <span className="text-red-400 ml-0.5">*</span>}
              </label>
              <input
                type="text"
                value={toolArgs[param.name] ?? param.default}
                onChange={(e) => setToolArgs((prev) => ({ ...prev, [param.name]: e.target.value }))}
                placeholder={param.description}
                className="w-full bg-slate-800 border border-slate-600 rounded px-3 py-2 text-sm text-white placeholder-slate-500 focus:outline-none focus:ring-2 focus:ring-primary-500"
              />
            </div>
          ))}

          {selectedTool && (
            <button
              onClick={() => executeMutation.mutate()}
              disabled={executeMutation.isPending}
              className="w-full flex items-center justify-center gap-2 py-3 rounded-lg font-medium transition-colors bg-primary-600 hover:bg-primary-700 text-white disabled:bg-slate-700 disabled:text-slate-400"
            >
              {executeMutation.isPending ? (
                <><Loader2 className="w-5 h-5 animate-spin" />Running…</>
              ) : (
                <><Play className="w-5 h-5" />Execute</>
              )}
            </button>
          )}

          {executeMutation.isError && <p className="text-sm text-red-400">{(executeMutation.error as Error).message}</p>}
          {executeMutation.isSuccess && <p className="text-sm text-green-400">Task started — check Results panel</p>}
        </>
      )}
    </div>
  )
}

function TrainingVMsTab() {
  const queryClient = useQueryClient()
  const [pendingVMs, setPendingVMs] = useState<Set<string>>(new Set())
  const [importResult, setImportResult] = useState<VMImportResponse | null>(null)
  const [importError, setImportError] = useState<string | null>(null)
  const [isImporting, setIsImporting] = useState(false)
  const fileInputRef = useRef<HTMLInputElement>(null)

  const { data: vmData, isLoading } = useQuery({
    queryKey: ['vms'],
    queryFn: () => api.listVMs(),
    refetchInterval: 5000,
  })

  const startMutation = useMutation({
    mutationFn: (vmId: string) => api.startVM(vmId),
    onMutate: (vmId) => setPendingVMs((prev) => { const next = new Set(prev); next.add(vmId); return next }),
    onSettled: (_data, _error, vmId) => {
      setPendingVMs((prev) => { const next = new Set(prev); next.delete(vmId); return next })
      queryClient.invalidateQueries({ queryKey: ['vms'] })
    },
  })

  const stopMutation = useMutation({
    mutationFn: (vmId: string) => api.stopVM(vmId),
    onMutate: (vmId) => setPendingVMs((prev) => { const next = new Set(prev); next.add(vmId); return next }),
    onSettled: (_data, _error, vmId) => {
      setPendingVMs((prev) => { const next = new Set(prev); next.delete(vmId); return next })
      queryClient.invalidateQueries({ queryKey: ['vms'] })
    },
  })

  const deleteMutation = useMutation({
    mutationFn: (vmId: string) => api.deleteVM(vmId),
    onSettled: () => queryClient.invalidateQueries({ queryKey: ['vms'] }),
  })

  const vms = vmData?.vms || []
  const customVMs = vms.filter((vm) => vm.category === 'custom')
  const owaspVMs = vms.filter((vm) => vm.category === 'owasp')
  const ctfVMs = vms.filter((vm) => vm.category === 'ctf')

  const handleToggle = (vm: VMInfo) => {
    if (vm.status === 'running') stopMutation.mutate(vm.vm_id)
    else startMutation.mutate(vm.vm_id)
  }

  const handleDelete = (vmId: string) => {
    if (confirm('Delete this VM? This will stop the container and remove it.')) deleteMutation.mutate(vmId)
  }

  const isActionPending = (vmId: string) => pendingVMs.has(vmId)

  const handleImportClick = () => {
    setImportResult(null)
    setImportError(null)
    fileInputRef.current?.click()
  }

  const handleFileChange = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0]
    if (!file) return
    e.target.value = ''
    setIsImporting(true)
    setImportResult(null)
    setImportError(null)
    try {
      const content = await file.text()
      const result = await api.importCompose(content)
      setImportResult(result)
      queryClient.invalidateQueries({ queryKey: ['vms'] })
    } catch (err) {
      setImportError(err instanceof Error ? err.message : 'Import failed')
    } finally {
      setIsImporting(false)
    }
  }

  return (
    <div className="p-4 space-y-4">
      <div className="flex items-center justify-between">
        <h3 className="text-sm font-semibold text-white">Training VMs</h3>
        <span className="text-xs text-slate-400">{vmData?.total_running || 0} running</span>
      </div>

      {isLoading ? (
        <div className="flex items-center gap-2 text-slate-400 text-sm">
          <Loader2 className="w-4 h-4 animate-spin" /><span>Loading VMs...</span>
        </div>
      ) : (
        <>
          {customVMs.length > 0 && <VMCategorySection title="Custom Labs" vms={customVMs} onToggle={handleToggle} isActionPending={isActionPending} onDelete={handleDelete} />}
          {owaspVMs.length > 0 && <VMCategorySection title="OWASP" vms={owaspVMs} onToggle={handleToggle} isActionPending={isActionPending} />}
          {ctfVMs.length > 0 && <VMCategorySection title="CTF" vms={ctfVMs} onToggle={handleToggle} isActionPending={isActionPending} />}
        </>
      )}

      <div className="pt-2 border-t border-slate-700">
        <input ref={fileInputRef} type="file" accept=".yml,.yaml" className="hidden" onChange={handleFileChange} />
        <button
          onClick={handleImportClick}
          disabled={isImporting}
          className={cn('w-full flex items-center justify-center gap-2 px-3 py-2 rounded-lg text-sm font-medium transition-colors bg-slate-700 text-slate-300 hover:bg-slate-600', isImporting && 'opacity-50 cursor-not-allowed')}
        >
          {isImporting ? <Loader2 className="w-4 h-4 animate-spin" /> : <Upload className="w-4 h-4" />}
          {isImporting ? 'Importing…' : 'Import docker-compose'}
        </button>

        {importResult && (
          <div className="mt-2 p-2 rounded-lg bg-slate-800 text-xs space-y-1">
            <div className="flex items-center gap-1 text-emerald-400">
              <CheckCircle2 className="w-3 h-3" />
              <span>{importResult.imported} imported, {importResult.failed} failed</span>
            </div>
            {importResult.results.map((r) => (
              <div key={r.service_name} className={cn('flex items-center gap-1', r.status === 'error' ? 'text-red-400' : r.status === 'skipped' ? 'text-slate-400' : 'text-slate-300')}>
                <span className="font-mono">{r.service_name}</span>
                <span className="text-slate-500">—</span>
                <span>{r.status}{r.message ? `: ${r.message}` : ''}</span>
              </div>
            ))}
          </div>
        )}

        {importError && (
          <div className="mt-2 flex items-center gap-1 text-xs text-red-400">
            <AlertCircle className="w-3 h-3 flex-shrink-0" /><span>{importError}</span>
          </div>
        )}
      </div>
    </div>
  )
}

function VMCategorySection({ title, vms, onToggle, isActionPending, onDelete }: {
  title: string; vms: VMInfo[]; onToggle: (vm: VMInfo) => void
  isActionPending: (vmId: string) => boolean; onDelete?: (vmId: string) => void
}) {
  return (
    <div className="space-y-2">
      <p className="text-xs text-slate-500 uppercase tracking-wider">{title}</p>
      {vms.map((vm) => (
        <VMCard key={vm.vm_id} vm={vm} onToggle={() => onToggle(vm)} isPending={isActionPending(vm.vm_id)} onDelete={onDelete ? () => onDelete(vm.vm_id) : undefined} />
      ))}
    </div>
  )
}

function VMCard({ vm, onToggle, isPending, onDelete }: {
  vm: VMInfo; onToggle: () => void; isPending: boolean; onDelete?: () => void
}) {
  const isRunning = vm.status === 'running'
  const isStarting = vm.status === 'starting' || isPending

  return (
    <div className="p-3 bg-slate-800 rounded-lg">
      <div className="flex items-center justify-between mb-1.5">
        <div className="flex items-center gap-2 min-w-0 flex-1">
          <div className={cn('w-2 h-2 rounded-full flex-shrink-0', isStarting ? 'bg-orange-400 animate-pulse' : isRunning ? 'bg-green-400' : 'bg-slate-500')} />
          <Server className="w-3.5 h-3.5 text-slate-400 flex-shrink-0" />
          <span className="text-sm text-white font-medium truncate">{vm.name}</span>
        </div>
        <div className="flex items-center gap-1 flex-shrink-0">
          {onDelete && (
            <button onClick={onDelete} disabled={isStarting} className="p-1 hover:bg-red-500/20 rounded transition-colors" title="Delete VM">
              <Trash2 className="w-3.5 h-3.5 text-red-400" />
            </button>
          )}
          <button
            onClick={onToggle}
            disabled={isStarting}
            className={cn('relative w-10 h-5 rounded-full transition-colors', isStarting ? 'bg-orange-500 animate-pulse cursor-not-allowed' : isRunning ? 'bg-green-600' : 'bg-slate-600')}
          >
            <div className={cn('absolute top-0.5 w-4 h-4 rounded-full bg-white transition-transform', isRunning ? 'translate-x-5' : 'translate-x-0.5')} />
          </button>
        </div>
      </div>

      <p className="text-xs text-slate-400 mb-1.5">{vm.description}</p>

      {isRunning && (
        <div className="space-y-1">
          <div className="flex items-center gap-2 text-xs flex-wrap">
            {vm.ip_address && <span className="text-green-400 font-mono bg-slate-900 px-1.5 py-0.5 rounded">{vm.ip_address}</span>}
            {vm.ports.length > 0 && <span className="text-slate-500">Ports: {vm.ports.join(', ')}</span>}
          </div>
          {vm.access_url && (
            <a href={vm.access_url} target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-1 text-xs text-cyan-400 hover:text-cyan-300 transition-colors">
              <ExternalLink className="w-3 h-3" /><span className="truncate">{vm.access_url}</span>
            </a>
          )}
        </div>
      )}

      {isStarting && !isRunning && (
        <div className="flex items-center gap-1 text-xs text-orange-400 mt-1">
          <Loader2 className="w-3 h-3 animate-spin" /><span>{isPending && vm.status === 'running' ? 'Stopping...' : 'Starting...'}</span>
        </div>
      )}
    </div>
  )
}

function TasksTab() {
  const { notifications, markSeen, markAllSeen } = useNotificationStore()

  const { data: tasks } = useQuery({
    queryKey: ['tasks'],
    queryFn: () => api.listTasks(),
    refetchInterval: 5000,
  })

  return (
    <div className="p-4 space-y-4">
      <div className="flex items-center justify-between">
        <h3 className="text-sm font-semibold text-white">Background Tasks</h3>
        {notifications.some((n) => !n.seen) && (
          <button onClick={markAllSeen} className="text-xs text-primary-400 hover:text-primary-300">Mark all read</button>
        )}
      </div>

      {tasks && tasks.length > 0 ? (
        <div className="space-y-2">
          {tasks.map((task) => (
            <div key={task.task_id} className="p-3 bg-slate-800 rounded-lg">
              <div className="flex items-center justify-between mb-2">
                <span className="text-sm text-white truncate">{task.task_name}</span>
                <TaskStatusBadge status={task.status} />
              </div>
              {task.status === 'running' && (
                <div className="w-full bg-slate-700 rounded-full h-1.5">
                  <div className="bg-primary-500 h-1.5 rounded-full transition-all" style={{ width: `${task.progress}%` }} />
                </div>
              )}
            </div>
          ))}
        </div>
      ) : (
        <p className="text-sm text-slate-500">No active tasks</p>
      )}

      {notifications.length > 0 && (
        <>
          <h4 className="text-xs text-slate-500 uppercase tracking-wider mt-4">Notifications</h4>
          <div className="space-y-2 max-h-64 overflow-y-auto">
            {notifications.slice(0, 10).map((notification) => (
              <div
                key={notification.task_id}
                onClick={() => markSeen(notification.task_id)}
                className={cn('p-3 rounded-lg cursor-pointer transition-colors', notification.seen ? 'bg-slate-800' : 'bg-slate-700 border-l-2 border-primary-500')}
              >
                <p className="text-sm text-white">{notification.summary}</p>
                <p className="text-xs text-slate-400 mt-1">{new Date(notification.timestamp).toLocaleTimeString()}</p>
              </div>
            ))}
          </div>
        </>
      )}
    </div>
  )
}

function TaskStatusBadge({ status }: { status: string }) {
  const styles: Record<string, string> = {
    pending: 'bg-yellow-500/20 text-yellow-400',
    running: 'bg-blue-500/20 text-blue-400',
    completed: 'bg-green-500/20 text-green-400',
    failed: 'bg-red-500/20 text-red-400',
  }
  return <span className={cn('px-2 py-0.5 rounded text-xs', styles[status] || styles.pending)}>{status}</span>
}

function SettingsTab() {
  const { theme, toggleTheme } = useThemeStore()

  const { data: safetyData, refetch: refetchSafety } = useQuery({
    queryKey: ['safety'],
    queryFn: () => api.getSafety(),
  })

  const safetyMutation = useMutation({
    mutationFn: (enabled: boolean) => api.setSafety(enabled),
    onSuccess: () => refetchSafety(),
  })

  return (
    <div className="p-4 space-y-4">
      <h3 className="text-sm font-semibold text-white">Settings</h3>

      {/* Theme */}
      <div className="p-3 bg-slate-800 rounded-lg">
        <p className="text-xs text-slate-500 uppercase tracking-wider mb-2">Appearance</p>
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2">
            {theme === 'dark' ? <Moon className="w-4 h-4 text-slate-400" /> : <Sun className="w-4 h-4 text-amber-400" />}
            <span className="text-sm text-white capitalize">{theme} Mode</span>
          </div>
          <button
            onClick={toggleTheme}
            className={cn('relative w-10 h-5 rounded-full transition-colors flex-shrink-0', theme === 'light' ? 'bg-amber-500' : 'bg-slate-600')}
          >
            <div className={cn('absolute top-0.5 w-4 h-4 rounded-full bg-white transition-transform', theme === 'light' ? 'translate-x-5' : 'translate-x-0.5')} />
          </button>
        </div>
      </div>

      {/* Safety Precautions */}
      <div className="p-3 bg-slate-800 rounded-lg space-y-2">
        <p className="text-xs text-slate-500 uppercase tracking-wider">Safety Precautions</p>
        <div className="flex items-center justify-between">
          <div>
            <p className="text-sm text-white">Localhost Protection</p>
            <p className="text-xs text-slate-400">Block tools targeting 127.x / localhost</p>
          </div>
          <button
            onClick={() => safetyMutation.mutate(!(safetyData?.localhost_protection ?? true))}
            disabled={safetyMutation.isPending}
            className={cn('relative w-10 h-5 rounded-full transition-colors flex-shrink-0', (safetyData?.localhost_protection ?? true) ? 'bg-green-600' : 'bg-slate-600')}
          >
            <div className={cn('absolute top-0.5 w-4 h-4 rounded-full bg-white transition-transform', (safetyData?.localhost_protection ?? true) ? 'translate-x-5' : 'translate-x-0.5')} />
          </button>
        </div>
        {!(safetyData?.localhost_protection ?? true) && (
          <p className="text-xs text-amber-400">Warning: localhost protection is disabled</p>
        )}
      </div>
    </div>
  )
}
