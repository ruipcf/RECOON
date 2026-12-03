/** @type {import('next').NextConfig} */
const nextConfig = {
  output: 'standalone',
  eslint: {
    ignoreDuringBuilds: true,
  },
  env: {
    NEXT_PUBLIC_NYXSTRIKE_URL: process.env.NEXT_PUBLIC_NYXSTRIKE_URL || 'http://localhost:8888',
  },
}

module.exports = nextConfig
