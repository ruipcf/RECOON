'use client'

import { useRef, useEffect, useState } from 'react'
import { Terminal, Plus, X, Loader2, AlertCircle, Pencil } from 'lucide-react'
import { useCmdTabsStore, useScanHistoryStore, CmdMessage, CmdTab } from '@/lib/store'
import { useMutation } from '@tanstack/react-query'
import { api, CMDTaskStatus } from '@/lib/api'
import { cn, formatTimestamp, generateId } from '@/lib/utils'

export function KaliTerminal() {
  const [input, setInput] = useState('')
  const [cmdHistoryIndex, setCmdHistoryIndex] = useState(-1)
  const [error, setError] = useState<string | null>(null)
  const messagesEndRef = useRef<HTMLDivElement>(null)
  const inputRef = useRef<HTMLTextAreaElement>(null)

  const { fetchHosts, fetchScans } = useScanHistoryStore()
  const pollsRef = useRef<Map<string, ReturnType<typeof setInterval>>>(new Map())

  // Clear all polls on unmount
  useEffect(() => {
    return () => { pollsRef.current.forEach((id: ReturnType<typeof setInterval>) => clearInterval(id)) }
  }, [])

  const {
    tabs,
    activeTabId,
    loadingTabs,
    addTab,
    removeTab,
    renameTab,
    setActiveTab,
    addMessage: addCmdMessage,
    addHistory: addCmdHistory,
    setLoading: setCmdLoading,
    setTabMetadata,
  } = useCmdTabsStore()

  const activeTab = tabs.find((t: CmdTab) => t.id === activeTabId) ?? tabs[0]
  const isLoading = loadingTabs[activeTab?.id] ?? false

  type CmdVars = { command: string; tabId: string }
  type CmdResult = { task_id: string; status: string }

  const finishTask = (result: CMDTaskStatus, command: string, tabId: string) => {
    setCmdLoading(tabId, false)
    if (result.status === 'error') {
      setError(result.output || 'Command failed')
    } else {
      if (result.output?.trim()) {
        addCmdMessage(tabId, {
          id: generateId(),
          role: 'output',
          content: result.output,
          timestamp: new Date().toISOString(),
        })
      }
      const cmdLower = command.trim().replace(/^sudo\s+/, '').toLowerCase()
      if (cmdLower.startsWith('nmap') && result.output?.includes('Nmap scan report')) {
        fetchHosts()
        fetchScans()
      }
    }
  }

  const cmdMutation = useMutation<CmdResult, Error, CmdVars>({
    mutationFn: ({ command }: CmdVars) => api.executeCommand(command),
    onMutate: ({ command, tabId }: CmdVars) => {
      setError(null)
      setCmdLoading(tabId, true)
      addCmdHistory(tabId, command)
      setCmdHistoryIndex(-1)
      addCmdMessage(tabId, {
        id: generateId(),
        role: 'user',
        content: `$ ${command}`,
        timestamp: new Date().toISOString(),
      })
    },
    onSuccess: ({ task_id }: CmdResult, { command, tabId }: CmdVars) => {
      const interval = setInterval(async () => {
        try {
          const result = await api.getCmdResult(task_id)
          if (result.status !== 'running') {
            clearInterval(interval)
            pollsRef.current.delete(task_id)
            finishTask(result, command, tabId)
          }
        } catch {
          clearInterval(interval)
          pollsRef.current.delete(task_id)
          setCmdLoading(tabId, false)
          setError('Lost connection to command result')
        }
      }, 2000)
      pollsRef.current.set(task_id, interval)
    },
    onError: (err: Error, { tabId }: CmdVars) => {
      setError(err.message)
      setCmdLoading(tabId, false)
    },
  })

  type MsfVars = { command: string; tabId: string; sessionName: string }
  type MsfResult = { output: string; session_name: string }

  const msfMutation = useMutation<MsfResult, Error, MsfVars>({
    mutationFn: ({ command, sessionName }: MsfVars) => api.msfExec(sessionName, command),
    onMutate: ({ command, tabId }: MsfVars) => {
      setError(null)
      setCmdLoading(tabId, true)
      addCmdHistory(tabId, command)
      setCmdHistoryIndex(-1)
      addCmdMessage(tabId, {
        id: generateId(),
        role: 'user',
        content: `meterpreter > ${command}`,
        timestamp: new Date().toISOString(),
      })
    },
    onSuccess: (result: MsfResult, { tabId }: MsfVars) => {
      setCmdLoading(tabId, false)
      if (result.output?.trim()) {
        addCmdMessage(tabId, {
          id: generateId(),
          role: 'output',
          content: result.output,
          timestamp: new Date().toISOString(),
        })
      }
    },
    onError: (err: Error, { tabId }: MsfVars) => {
      setError(err.message)
      setCmdLoading(tabId, false)
    },
  })

  // suppress unused warning — setTabMetadata is exported for AuthGuard but also available here
  void setTabMetadata

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault()
    if (!input.trim() || isLoading) return
    const msfSession = activeTab?.metadata?.msfSession
    if (msfSession) {
      msfMutation.mutate({ command: input.trim(), tabId: activeTab.id, sessionName: msfSession })
    } else {
      cmdMutation.mutate({ command: input.trim(), tabId: activeTab.id })
    }
    setInput('')
  }

  const handleKeyDown = (e: React.KeyboardEvent<HTMLTextAreaElement>) => {
    if (e.key === 'Enter' && !e.shiftKey) {
      e.preventDefault()
      handleSubmit(e)
    }

    const tabHistory = activeTab?.cmdHistory ?? []
    if (tabHistory.length > 0) {
      if (e.key === 'ArrowUp') {
        e.preventDefault()
        const newIndex = cmdHistoryIndex < tabHistory.length - 1 ? cmdHistoryIndex + 1 : cmdHistoryIndex
        setCmdHistoryIndex(newIndex)
        setInput(tabHistory[tabHistory.length - 1 - newIndex] || '')
      } else if (e.key === 'ArrowDown') {
        e.preventDefault()
        const newIndex = cmdHistoryIndex > 0 ? cmdHistoryIndex - 1 : -1
        setCmdHistoryIndex(newIndex)
        setInput(newIndex >= 0 ? tabHistory[tabHistory.length - 1 - newIndex] || '' : '')
      }
    }
  }

  useEffect(() => {
    messagesEndRef.current?.scrollIntoView({ behavior: 'smooth' })
  }, [activeTab?.messages])

  useEffect(() => {
    if (inputRef.current) {
      inputRef.current.style.height = 'auto'
      inputRef.current.style.height = `${inputRef.current.scrollHeight}px`
    }
  }, [input])

  useEffect(() => {
    if (!isLoading) {
      inputRef.current?.focus()
    }
  }, [isLoading])

  return (
    <div className="flex flex-col h-full bg-black">
      <CmdTabBar
        tabs={tabs}
        activeTabId={activeTab?.id}
        onSelect={(id) => { setActiveTab(id); setCmdHistoryIndex(-1) }}
        onAdd={addTab}
        onRemove={removeTab}
        onRename={renameTab}
      />

      <div className="flex-1 overflow-y-auto p-4 space-y-3">
        {activeTab?.messages.length === 0 ? (
          <div className="flex flex-col items-center justify-center h-full gap-3">
            <Terminal className="w-12 h-12 text-green-800" />
            <p className="font-mono text-sm text-green-700">
              Kali Linux Terminal — {activeTab?.name}
            </p>
            <p className="font-mono text-xs text-green-900">
              Type a command to get started (e.g. nmap -sV 192.168.1.1)
            </p>
          </div>
        ) : (
          activeTab?.messages.map((msg) => (
            <CmdMessageBubble key={msg.id} message={msg} />
          ))
        )}

        {isLoading && <CmdLoadingIndicator />}

        {error && (
          <div className="flex gap-2 items-start">
            <AlertCircle className="w-4 h-4 text-red-400 mt-0.5 flex-shrink-0" />
            <p className="font-mono text-sm text-red-400">{error}</p>
          </div>
        )}

        <div ref={messagesEndRef} />
      </div>

      <div className="border-t border-green-900/40 p-3">
        <form onSubmit={handleSubmit} className="relative">
          <textarea
            ref={inputRef}
            value={input}
            onChange={(e) => setInput(e.target.value)}
            onKeyDown={handleKeyDown}
            placeholder={activeTab?.metadata?.msfSession ? 'meterpreter > ...' : 'Type a command... (e.g. nmap -sV 172.20.0.5)'}
            className="w-full bg-black border border-green-700 text-green-400 font-mono text-sm rounded-lg py-3 pl-4 pr-14 resize-none focus:outline-none focus:ring-2 focus:ring-green-500 focus:border-transparent min-h-[48px] max-h-[200px] placeholder-green-900"
            rows={1}
            disabled={isLoading}
          />
          <button
            type="submit"
            disabled={!input.trim() || isLoading}
            className={cn(
              'absolute right-2 top-1/2 -translate-y-1/2 w-9 h-9 rounded-lg transition-colors flex items-center justify-center',
              input.trim() && !isLoading
                ? 'bg-green-600 hover:bg-green-700 text-white'
                : 'bg-slate-800 text-slate-600 cursor-not-allowed'
            )}
          >
            {isLoading ? (
              <Loader2 className="w-4 h-4 animate-spin" />
            ) : (
              <Terminal className="w-4 h-4" />
            )}
          </button>
        </form>
      </div>
    </div>
  )
}

function CmdMessageBubble({ message }: { message: CmdMessage }) {
  const isUser = message.role === 'user'
  return (
    <div className="message-enter">
      {isUser ? (
        <div className="bg-black rounded-lg px-4 py-2 border border-green-900">
          <p className="font-mono text-sm text-green-400 whitespace-pre-wrap">{message.content}</p>
        </div>
      ) : (
        <div className="bg-black rounded-lg px-4 py-3 border border-green-900/50">
          <p className="font-mono text-sm text-green-300 whitespace-pre-wrap">{message.content}</p>
          <p className="text-xs text-green-800 mt-2 font-sans">{formatTimestamp(message.timestamp)}</p>
        </div>
      )}
    </div>
  )
}

function CmdLoadingIndicator() {
  return (
    <div className="bg-black rounded-lg px-4 py-3 border border-green-900">
      <div className="flex items-center gap-2">
        <Loader2 className="w-4 h-4 text-green-400 animate-spin" />
        <span className="font-mono text-sm text-green-400">Executing...</span>
      </div>
    </div>
  )
}

function CmdTabBar({
  tabs,
  activeTabId,
  onSelect,
  onAdd,
  onRemove,
  onRename,
}: {
  tabs: CmdTab[]
  activeTabId: string
  onSelect: (id: string) => void
  onAdd: () => void
  onRemove: (id: string) => void
  onRename: (id: string, name: string) => void
}) {
  const [renamingId, setRenamingId] = useState<string | null>(null)
  const [renameValue, setRenameValue] = useState('')
  const renameInputRef = useRef<HTMLInputElement>(null)

  useEffect(() => {
    if (renamingId && renameInputRef.current) {
      renameInputRef.current.focus()
      renameInputRef.current.select()
    }
  }, [renamingId])

  const startRename = (id: string, currentName: string) => {
    setRenamingId(id)
    setRenameValue(currentName)
  }

  const commitRename = () => {
    if (renamingId && renameValue.trim()) {
      onRename(renamingId, renameValue.trim())
    }
    setRenamingId(null)
  }

  return (
    <div className="flex items-center gap-1 px-2 pt-2 pb-0 bg-black border-b border-green-900/40 overflow-x-auto scrollbar-thin">
      {tabs.map((tab) => (
        <div
          key={tab.id}
          className={cn(
            'group flex items-center gap-1 px-3 py-1.5 rounded-t text-xs font-mono cursor-pointer select-none flex-shrink-0 border-b-2 transition-colors',
            tab.id === activeTabId
              ? 'bg-green-950 border-green-500 text-green-300'
              : 'bg-transparent border-transparent text-green-700 hover:text-green-400 hover:bg-green-950/40'
          )}
          onClick={() => onSelect(tab.id)}
        >
          <Terminal className="w-3 h-3 flex-shrink-0" />

          {renamingId === tab.id ? (
            <input
              ref={renameInputRef}
              value={renameValue}
              onChange={(e) => setRenameValue(e.target.value)}
              onBlur={commitRename}
              onKeyDown={(e) => {
                if (e.key === 'Enter') commitRename()
                if (e.key === 'Escape') setRenamingId(null)
                e.stopPropagation()
              }}
              onClick={(e) => e.stopPropagation()}
              className="bg-transparent outline-none border-b border-green-500 text-green-300 w-24 font-mono text-xs"
            />
          ) : (
            <span
              className="max-w-[120px] truncate"
              onDoubleClick={(e) => { e.stopPropagation(); startRename(tab.id, tab.name) }}
              title="Double-click to rename"
            >
              {tab.name}
            </span>
          )}

          <button
            onClick={(e) => { e.stopPropagation(); startRename(tab.id, tab.name) }}
            className="opacity-0 group-hover:opacity-60 hover:!opacity-100 transition-opacity ml-0.5"
            title="Rename"
          >
            <Pencil className="w-2.5 h-2.5" />
          </button>

          {tabs.length > 1 && (
            <button
              onClick={(e) => { e.stopPropagation(); onRemove(tab.id) }}
              className="opacity-0 group-hover:opacity-60 hover:!opacity-100 transition-opacity"
              title="Close tab"
            >
              <X className="w-3 h-3" />
            </button>
          )}
        </div>
      ))}

      <button
        onClick={onAdd}
        className="flex-shrink-0 p-1.5 text-green-700 hover:text-green-400 hover:bg-green-950/40 rounded transition-colors"
        title="New terminal"
      >
        <Plus className="w-3.5 h-3.5" />
      </button>
    </div>
  )
}
