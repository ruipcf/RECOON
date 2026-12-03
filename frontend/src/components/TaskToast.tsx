'use client'

import { useEffect, useRef, useState } from 'react'
import { CheckCircle, XCircle, X } from 'lucide-react'
import { useNotificationStore } from '@/lib/store'
import { cn } from '@/lib/utils'

interface ToastItem {
  id: string
  summary: string
  status: string
  visible: boolean
}

export function TaskToast() {
  const { notifications, markSeen } = useNotificationStore()
  const [toasts, setToasts] = useState<ToastItem[]>([])
  const seenIds = useRef<Set<string>>(new Set())

  // Watch for new unseen notifications and display them as toasts
  useEffect(() => {
    const unseen = notifications.filter((n) => !n.seen && !seenIds.current.has(n.task_id))
    for (const n of unseen) {
      seenIds.current.add(n.task_id)
      const toast: ToastItem = {
        id: n.task_id,
        summary: n.summary,
        status: n.status,
        visible: true,
      }
      setToasts((prev) => [...prev.slice(-4), toast])

      // Auto-dismiss after 5 seconds
      setTimeout(() => {
        setToasts((prev) =>
          prev.map((t) => (t.id === n.task_id ? { ...t, visible: false } : t))
        )
        setTimeout(() => {
          setToasts((prev) => prev.filter((t) => t.id !== n.task_id))
          markSeen(n.task_id)
        }, 300)
      }, 5000)
    }
  }, [notifications, markSeen])

  const dismiss = (id: string) => {
    setToasts((prev) => prev.map((t) => (t.id === id ? { ...t, visible: false } : t)))
    setTimeout(() => {
      setToasts((prev) => prev.filter((t) => t.id !== id))
      markSeen(id)
    }, 300)
  }

  if (toasts.length === 0) return null

  return (
    <div className="fixed top-4 right-4 z-50 flex flex-col gap-2 pointer-events-none">
      {toasts.map((toast) => (
        <div
          key={toast.id}
          className={cn(
            'pointer-events-auto flex items-start gap-3 px-4 py-3 rounded-lg shadow-lg border max-w-xs transition-all duration-300',
            toast.visible ? 'opacity-100 translate-x-0' : 'opacity-0 translate-x-full',
            toast.status === 'completed'
              ? 'bg-slate-800 border-green-600/50'
              : 'bg-slate-800 border-red-600/50'
          )}
        >
          {toast.status === 'completed' ? (
            <CheckCircle className="w-4 h-4 text-green-400 flex-shrink-0 mt-0.5" />
          ) : (
            <XCircle className="w-4 h-4 text-red-400 flex-shrink-0 mt-0.5" />
          )}
          <p className="text-sm text-white flex-1">{toast.summary}</p>
          <button
            onClick={() => dismiss(toast.id)}
            className="text-slate-400 hover:text-white transition-colors flex-shrink-0"
          >
            <X className="w-3.5 h-3.5" />
          </button>
        </div>
      ))}
    </div>
  )
}
