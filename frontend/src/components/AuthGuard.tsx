'use client'

import { useEffect, useRef, useState } from 'react'
import { useRouter } from 'next/navigation'
import { useAuthStore } from '@/lib/auth'
import { useNotificationStore, useCmdTabsStore, useScanHistoryStore, useMsfModuleStore, type Notification } from '@/lib/store'
import { api } from '@/lib/api'
import { Loader2, Shield } from 'lucide-react'

function useNotificationPoller() {
  const { addNotification } = useNotificationStore()
  const { addTab, renameTab, addMessage, setTabMetadata } = useCmdTabsStore()
  const { fetchHosts, fetchScans } = useScanHistoryStore()
  const { setMsfModules, setMsfCheckRunning } = useMsfModuleStore()
  // Tracks task_ids already handled per notification type
  const msfDoneRef = useRef<Set<string>>(new Set())
  const handledRef = useRef<Set<string>>(new Set())

  useEffect(() => {
    const poll = async () => {
      let data: { notifications: Array<{
        task_id: string
        task_name: string
        task_type: string
        status: string
        summary: string
        result: unknown
        timestamp: string
        seen: boolean
      }> }

      try {
        data = await api.getNotifications() as typeof data
      } catch {
        return
      }

      const existingIds = new Set(
        useNotificationStore.getState().notifications.map((n: Notification) => n.task_id)
      )

      for (const n of data.notifications ?? []) {
        // Feed into the notification store if not already there
        if (!existingIds.has(n.task_id)) {
          addNotification({
            task_id: n.task_id,
            task_name: n.task_name,
            status: n.status,
            summary: n.summary,
            timestamp: n.timestamp,
            seen: n.seen,
          })
        }

        // Refresh hosts table when a vulnerability scan completes; MSF check will start shortly
        if (
          !handledRef.current.has(`vuln:${n.task_id}`) &&
          n.task_type === 'vulnerability_scan' &&
          n.status === 'completed'
        ) {
          handledRef.current.add(`vuln:${n.task_id}`)
          setMsfCheckRunning(true)
          fetchHosts()
          fetchScans()
        }

        // Update MSF module map when the MSF check task completes
        if (
          !handledRef.current.has(`msf:${n.task_id}`) &&
          n.task_type === 'msf_check' &&
          n.status === 'completed'
        ) {
          handledRef.current.add(`msf:${n.task_id}`)
          setMsfCheckRunning(false)
          const result = n.result as Record<string, string | null> | null
          if (result && typeof result === 'object') {
            setMsfModules(result)
          }
          fetchHosts()
        }

        // Create a terminal tab when a Metasploit session is opened
        if (
          !msfDoneRef.current.has(n.task_id) &&
          n.task_type === 'cve_exploit' &&
          n.status === 'completed'
        ) {
          msfDoneRef.current.add(n.task_id)
          const result = n.result as { status?: string; session_name?: string; session_type?: string; output?: string } | null
          const output = result?.output ?? (typeof n.result === 'string' ? n.result : '')
          const sessionName = result?.session_name
          const sessionType = result?.session_type ?? 'shell'

          if (sessionName || /session \d+ opened/i.test(output)) {
            const label = n.task_name.replace(/^CVE Exploit:\s*/i, '')
            const tabId = addTab()
            renameTab(tabId, `MSF: ${label}`)
            const promptHint = sessionType === 'meterpreter'
              ? '=== Interactive meterpreter session — type commands below ==='
              : '=== Interactive shell session — type commands below ==='
            addMessage(tabId, {
              id: Math.random().toString(36).slice(2, 9),
              role: 'output',
              content: `=== Metasploit session opened ===\n\n${output}${sessionName ? `\n\n${promptHint}` : '\n\n=== Session closed — tip: re-run exploit to get interactive session ==='}`,
              timestamp: n.timestamp,
            })
            if (sessionName) {
              setTabMetadata(tabId, { msfSession: sessionName, sessionType })
            }
          }
        }
      }
    }

    const id = setInterval(poll, 3000)
    poll()
    return () => clearInterval(id)
  }, [addNotification, addTab, renameTab, addMessage, setTabMetadata, fetchHosts, fetchScans, setMsfModules, setMsfCheckRunning])
}

function NotificationWatcher() {
  useNotificationPoller()
  return null
}

export function AuthGuard({ children }: { children: React.ReactNode }) {
  const { isAuthenticated } = useAuthStore()
  const router = useRouter()
  const [mounted, setMounted] = useState(false)

  useEffect(() => {
    setMounted(true)
  }, [])

  useEffect(() => {
    if (mounted && !isAuthenticated) {
      router.push('/login')
    }
  }, [mounted, isAuthenticated, router])

  // Don't render until mounted (avoids hydration mismatch with localStorage)
  if (!mounted) {
    return (
      <div className="min-h-screen bg-dark-200 flex items-center justify-center">
        <div className="text-center">
          <Shield className="w-12 h-12 text-primary-500 mx-auto mb-4" />
          <Loader2 className="w-6 h-6 text-slate-400 animate-spin mx-auto" />
        </div>
      </div>
    )
  }

  if (!isAuthenticated) {
    return null
  }

  return (
    <>
      <NotificationWatcher />
      {children}
    </>
  )
}
