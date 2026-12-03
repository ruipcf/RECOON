'use client'

import { useState } from 'react'
import { Target, ChevronLeft, ChevronRight } from 'lucide-react'
import { ScanResultsPanel } from '@/components/ScanResultsPanel'
import { KaliTerminal } from '@/components/KaliTerminal'
import { Sidebar } from '@/components/Sidebar'
import { Header } from '@/components/Header'
import { AuthGuard } from '@/components/AuthGuard'
import { TaskToast } from '@/components/TaskToast'
import { useAppStore, useScanHistoryStore } from '@/lib/store'

export default function Home() {
  const [sidebarOpen, setSidebarOpen] = useState(true)
  const { showScanResults, setShowScanResults } = useAppStore()
  const { hosts } = useScanHistoryStore()

  return (
    <AuthGuard>
      <TaskToast />
      <div className="flex h-screen bg-dark-200">
        <Sidebar isOpen={sidebarOpen} onToggle={() => setSidebarOpen(!sidebarOpen)} />

        <div className="flex-1 flex flex-col min-w-0">
          <Header onMenuClick={() => setSidebarOpen(!sidebarOpen)} />

          <main className="flex-1 overflow-hidden flex h-full">
            {/* Kali Linux terminal — main content */}
            <div className="flex-1 min-w-0 h-full overflow-hidden">
              <KaliTerminal />
            </div>

            {/* Scan results panel toggle tab */}
            {!showScanResults && (
              <button
                onClick={() => setShowScanResults(true)}
                className="flex-shrink-0 flex items-center gap-2 bg-slate-800 border-l border-slate-700 px-3 py-4 hover:bg-slate-700 transition-colors self-center rounded-l-lg -mr-0"
                title="Open Scan Results"
              >
                <div className="flex flex-col items-center gap-1">
                  <ChevronLeft className="w-4 h-4 text-primary-400" />
                  <Target className="w-4 h-4 text-primary-400" />
                  {hosts.length > 0 && (
                    <span className="text-xs text-slate-400">{hosts.length}</span>
                  )}
                </div>
              </button>
            )}

            {/* Scan results panel */}
            {showScanResults && (
              <div className="flex-shrink-0 flex">
                <button
                  onClick={() => setShowScanResults(false)}
                  className="flex items-center bg-slate-800 border-l border-slate-700 px-2 hover:bg-slate-700 transition-colors self-stretch"
                  title="Close Scan Results"
                >
                  <ChevronRight className="w-4 h-4 text-slate-400" />
                </button>
                <ScanResultsPanel />
              </div>
            )}
          </main>
        </div>
      </div>
    </AuthGuard>
  )
}
