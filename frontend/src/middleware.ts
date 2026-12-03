import { NextResponse } from 'next/server'
import type { NextRequest } from 'next/server'

export function middleware(request: NextRequest) {
  const backendUrl = process.env.BACKEND_URL || 'http://localhost:8000'
  const { pathname, search } = request.nextUrl
  return NextResponse.rewrite(`${backendUrl}${pathname}${search}`)
}

export const config = {
  matcher: '/api/:path*',
}
