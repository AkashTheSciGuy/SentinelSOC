
import { useEffect, useState } from 'react'
import type { FormEvent, ReactNode } from 'react'
import './AuthGate.css'

type Session = {
  authenticated: boolean
  username: string
}

type Props = {
  children: (username: string) => ReactNode
}

export default function AuthGate({ children }: Props) {
  const [session, setSession] = useState<Session | null>(null)
  const [checking, setChecking] = useState(true)
  const [username, setUsername] = useState('analyst')
  const [password, setPassword] = useState('')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)

  async function checkSession() {
    try {
      const response = await fetch('/api/auth/me', {
        credentials: 'same-origin',
        cache: 'no-store',
      })

      if (response.status === 401) {
        setSession(null)
        return
      }

      if (!response.ok) {
        throw new Error('Unable to verify session.')
      }

      const data: Session = await response.json()
      setSession(data)
    } catch {
      setSession(null)
      setError('Unable to connect to SentinelSOC.')
    } finally {
      setChecking(false)
    }
  }

  useEffect(() => {
    void checkSession()

    const timer = window.setInterval(() => {
      void checkSession()
    }, 30000)

    return () => window.clearInterval(timer)
  }, [])

  async function login(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()

    if (busy) return

    setBusy(true)
    setError('')

    try {
      const response = await fetch('/api/auth/login', {
        method: 'POST',
        credentials: 'same-origin',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ username, password }),
      })

      const data = await response.json()

      if (!response.ok) {
        throw new Error(
          typeof data.detail === 'string'
            ? data.detail
            : 'Authentication failed.',
        )
      }

      setSession(data)
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : 'Unable to connect to the backend.',
      )
    } finally {
      setPassword('')
      setBusy(false)
    }
  }

  async function logout() {
    if (busy) return

    setBusy(true)
    setError('')

    try {
      const response = await fetch('/api/auth/logout', {
        method: 'POST',
        credentials: 'same-origin',
      })

      if (!response.ok) {
        throw new Error('Logout failed.')
      }

      setSession(null)
      setPassword('')
    } catch (err) {
      setError(String(err))
    } finally {
      setBusy(false)
    }
  }

  if (checking) {
    return (
      <div className="auth-screen">
        <p>Verifying secure session...</p>
      </div>
    )
  }

  if (session?.authenticated) {
    return (
      <>
        <div className="session-bar">
          <div>
            <span className="session-dot" />
            Authenticated as <strong>{session.username}</strong>
          </div>

          {error && <span role="alert">{error}</span>}

          <button
            className="secondary"
            disabled={busy}
            onClick={() => void logout()}
          >
            Sign Out
          </button>
        </div>

        {children(session.username)}
      </>
    )
  }

  return (
    <div className="auth-screen">
      <div className="auth-card">
        <div className="auth-logo">S</div>

        <div className="auth-eyebrow">
          SECURITY OPERATIONS CENTER
        </div>

        <h1>SentinelSOC</h1>

        <p className="auth-subtitle">
          Sign in to your analyst workspace.
        </p>

        {error && (
          <div className="auth-error" role="alert">
            {error}
          </div>
        )}

        <form onSubmit={login}>
          <label>
            Username
            <input
              type="text"
              autoComplete="username"
              value={username}
              maxLength={100}
              onChange={e => setUsername(e.target.value)}
              required
              disabled={busy}
            />
          </label>

          <label>
            Password
            <input
              type="password"
              autoComplete="current-password"
              value={password}
              maxLength={256}
              onChange={e => setPassword(e.target.value)}
              required
              disabled={busy}
            />
          </label>

          <button
            type="submit"
            className="auth-submit"
            disabled={busy}
          >
            {busy ? 'Authenticating...' : 'Sign In'}
          </button>
        </form>

        <div className="auth-footer">
          <span className="session-dot" />
          Local deployment
          <p>
            Security investigations remain on this system.
          </p>
        </div>
      </div>
    </div>
  )
}
