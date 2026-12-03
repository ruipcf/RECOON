'use client'

import { Menu, Bell, LogOut, User, Loader2 } from 'lucide-react'
import { useQuery } from '@tanstack/react-query'
import { api } from '@/lib/api'
import { useNotificationStore } from '@/lib/store'
import { useAuthStore } from '@/lib/auth'

interface HeaderProps {
  onMenuClick: () => void
}

export function Header({ onMenuClick }: HeaderProps) {
  const { notifications } = useNotificationStore()
  const unseenCount = notifications.filter((n) => !n.seen).length
  const { username, role, logout } = useAuthStore()

  const { data: health } = useQuery({
    queryKey: ['health'],
    queryFn: () => api.getHealth(),
    refetchInterval: 30000,
  })

  const { data: runningTasks } = useQuery({
    queryKey: ['tasks', 'running'],
    queryFn: () => api.listTasks('running'),
    refetchInterval: 3000,
  })

  return (
    <header className="h-16 bg-dark-100 border-b border-slate-700 flex items-center justify-between px-4">
      <div className="flex items-center gap-4">
        <button
          onClick={onMenuClick}
          className="p-2 hover:bg-slate-700 rounded-lg transition-colors"
        >
          <Menu className="w-5 h-5 text-slate-300" />
        </button>

        <div className="flex items-center gap-2">
          <h1 className="text-xl font-bold text-white font-arcade">RECOON</h1>
        </div>
      </div>

      <div className="flex items-center gap-4">
        {/* Running scans indicator */}
        {runningTasks && runningTasks.length > 0 && (
          <div className="flex items-center gap-2 text-sm bg-cyan-500/10 border border-cyan-500/30 rounded-lg px-3 py-1.5">
            <Loader2 className="w-3.5 h-3.5 text-cyan-400 animate-spin" />
            <span className="text-cyan-400 font-medium">
              {runningTasks.length} scan{runningTasks.length > 1 ? 's' : ''} running
            </span>
            <div className="hidden sm:flex flex-col gap-0.5 ml-1 max-w-[200px]">
              {runningTasks.slice(0, 2).map((t) => (
                <span key={t.task_id} className="text-xs text-cyan-300/70 truncate">
                  {t.task_name}
                </span>
              ))}
              {runningTasks.length > 2 && (
                <span className="text-xs text-cyan-300/50">+{runningTasks.length - 2} more</span>
              )}
            </div>
          </div>
        )}

        {/* Status indicator */}
        <div className="flex items-center gap-2 text-sm">
          <div
            className={`w-2 h-2 rounded-full ${
              health?.status === 'healthy' ? 'bg-green-400' : 'bg-yellow-400'
            }`}
          />
          <span className="text-slate-400">
            {health?.status === 'healthy' ? 'Online' : 'Connecting...'}
          </span>
        </div>

        {/* Notifications */}
        <button className="relative p-2 hover:bg-slate-700 rounded-lg transition-colors">
          <Bell className="w-5 h-5 text-slate-300" />
          {unseenCount > 0 && (
            <span className="absolute -top-1 -right-1 w-5 h-5 bg-red-500 text-white text-xs rounded-full flex items-center justify-center">
              {unseenCount}
            </span>
          )}
        </button>

        {/* User info & logout */}
        <div className="flex items-center gap-3 pl-3 border-l border-slate-700">
          <div className="flex items-center gap-2">
            <User className="w-4 h-4 text-slate-400" />
            <span className="text-sm text-slate-300">{username}</span>
            {role === 'admin' && (
              <span className="text-xs bg-amber-600/20 text-amber-400 px-1.5 py-0.5 rounded">
                admin
              </span>
            )}
          </div>
          <button
            onClick={logout}
            className="p-2 hover:bg-red-500/20 rounded-lg transition-colors"
            title="Logout"
          >
            <LogOut className="w-4 h-4 text-slate-400 hover:text-red-400" />
          </button>
        </div>
      </div>
    </header>
  )
}
