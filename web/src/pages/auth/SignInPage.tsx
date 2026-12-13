import { useEffect, useState, type FormEvent, type ReactNode } from 'react'
import { ArrowRight, RefreshCw } from 'lucide-react'
import { Navigate, useLocation, useNavigate } from 'react-router-dom'
import { Button, Callout, Field } from '../../components/ui'
import { ThemeToggle } from '../../components/Theme'
import { BrandMark } from '../../components/BrandMark'
import { useControlPlane } from '../../lib/control-plane'
import { safeReturnPath } from '../../lib/safe-navigation'
import { InstanceArt } from './InstanceArt'
import './auth.css'

function AuthFrame({ title, description, children }: { title: string; description?: string; children: ReactNode }) {
  return <div className="auth-page">
    <main className="auth-content" aria-labelledby="auth-title">
      <header className="auth-bar">
        <div className="auth-brand">
          <BrandMark className="auth-brand__mark" />
          <span>Laneway <small>Instance</small></span>
        </div>
        <ThemeToggle />
      </header>
      <div className="auth-intro">
        <h1 id="auth-title">{title}</h1>
        {description ? <p>{description}</p> : null}
      </div>
      {children}
    </main>
    <InstanceArt />
  </div>
}

function useReturnPath() {
  const location = useLocation()
  const state = location.state as { from?: unknown } | null
  return safeReturnPath(state?.from)
}

export function AuthenticationUnavailablePage() {
  const { authError, authPending, retryAuthentication } = useControlPlane()
  return <AuthFrame title="Controller unavailable">
    <div className="auth-panel">
      <div role="alert"><Callout tone="danger">{authError || 'Authentication is unavailable.'}</Callout></div>
      <div className="auth-actions"><Button type="button" variant="primary" disabled={authPending} onClick={() => void retryAuthentication()}>
        <RefreshCw aria-hidden="true" size={15} /> {authPending ? 'Retrying…' : 'Retry'}
      </Button></div>
    </div>
  </AuthFrame>
}

export function SetupRequiredPage() {
  const { authState, live, retryAuthentication } = useControlPlane()
  const { hash } = useLocation()
  const navigate = useNavigate()
  const [invite, setInvite] = useState(() => /^#invite=([A-Za-z0-9_-]{43})$/.exec(hash)?.[1] ?? '')
  useEffect(() => {
    if (hash.startsWith('#invite=')) navigate('/setup', { replace: true })
  }, [hash, navigate])
  if (!live || authState === 'authenticated') return <Navigate to="/overview" replace />
  if (authState === 'checking') return <AuthFrame title="Checking setup"><p className="auth-panel" role="status">Checking controller setup…</p></AuthFrame>
  if (authState === 'unavailable') return <AuthenticationUnavailablePage />
  if (authState === 'anonymous') return <Navigate to="/sign-in" replace />
  if (invite) return <SetupInviteForm invite={invite} onComplete={() => {
    setInvite('')
    void retryAuthentication()
  }} />
  return <AuthFrame title="Setup required">
    <div className="auth-panel">
      <p>Complete administrator setup on the control node.</p>
      <div className="auth-actions"><Button type="button" variant="primary" onClick={() => void retryAuthentication()}>
        <RefreshCw aria-hidden="true" size={15} /> Retry
      </Button></div>
    </div>
  </AuthFrame>
}

function SetupInviteForm({ invite, onComplete }: { invite: string; onComplete: () => void }) {
  const [pending, setPending] = useState(false)
  const [error, setError] = useState('')

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (pending) return
    const form = event.currentTarget
    const data = new FormData(form)
    const username = String(data.get('username') ?? '').trim()
    const password = String(data.get('password') ?? '')
    const bytes = new TextEncoder().encode(password).length
    if (bytes < 15 || bytes > 1024) {
      setError('Use a password between 15 and 1,024 bytes.')
      return
    }
    if (password !== data.get('confirmation')) {
      setError('The passwords do not match.')
      return
    }
    setPending(true)
    setError('')
    try {
      const response = await fetch('/v1/admin/auth/bootstrap', {
        method: 'POST',
        credentials: 'omit',
        cache: 'no-store',
        redirect: 'error',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username, password, grant: invite }),
      })
      if (response.status === 204) {
        form.reset()
        onComplete()
      } else if (response.status === 401 || response.status === 409) {
        setError('This invite is invalid, expired, or already used. Ask your Platform administrator for a new link.')
      } else if (response.status === 429) {
        setError('Too many attempts. Wait a moment and try again.')
      } else {
        setError('Setup could not be completed. Check your details and try again.')
      }
    } catch {
      setError('Could not reach the controller. Try again.')
    } finally {
      setPending(false)
    }
  }

  return <AuthFrame title="Set up your administrator account" description="Use a unique password with at least 15 characters.">
    <form className="auth-panel" onSubmit={submit}>
      <Field label="Username"><input name="username" autoComplete="username" autoCapitalize="none" spellCheck={false} required pattern="[a-z0-9][a-z0-9._\-]{1,62}[a-z0-9]" title="Use lowercase letters, numbers, dots, hyphens or underscores. Start and end with a letter or number." minLength={3} maxLength={64} /></Field>
      <Field label="Password"><input name="password" type="password" autoComplete="new-password" required /></Field>
      <Field label="Confirm password"><input name="confirmation" type="password" autoComplete="new-password" required /></Field>
      {error ? <div role="alert"><Callout tone="danger">{error}</Callout></div> : null}
      <Button className="auth-submit" type="submit" variant="primary" disabled={pending}>{pending ? 'Creating account…' : 'Create administrator account'}</Button>
    </form>
  </AuthFrame>
}

export function SignInPage() {
  const navigate = useNavigate()
  const destination = useReturnPath()
  const { signIn, authError, authPending, authState, live } = useControlPlane()
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [submitted, setSubmitted] = useState(false)

  if (!live || authState === 'authenticated') return <Navigate to={destination} replace />
  if (authState === 'checking') return <AuthFrame title="Checking session"><p className="auth-panel" role="status">Checking administrator session…</p></AuthFrame>
  if (authState === 'bootstrap_required') return <Navigate to="/setup" replace />
  if (authState === 'unavailable') return <AuthenticationUnavailablePage />

  const normalizedUsername = username.trim()
  const passwordBytes = new TextEncoder().encode(password).length
  const usernameInvalid = normalizedUsername.length < 3 || normalizedUsername.length > 64 || !/^[a-z0-9](?:[a-z0-9._-]{1,62}[a-z0-9])?$/.test(normalizedUsername)
  const passwordInvalid = passwordBytes < 15 || passwordBytes > 1024
  const usernameError = submitted && usernameInvalid
    ? 'Enter a valid administrator username.'
    : undefined
  const passwordError = submitted && passwordInvalid
    ? 'Enter your administrator password.'
    : undefined

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    setSubmitted(true)
    if (usernameInvalid || passwordInvalid) return
    const accepted = await signIn(normalizedUsername, password)
    setPassword('')
    if (accepted) navigate(destination, { replace: true })
  }

  return <AuthFrame title="Sign in to Laneway" description="Use your administrator account for this instance.">
    <form className="auth-panel" noValidate onSubmit={handleSubmit}>
      <Field label="Username" error={usernameError}>
        <input
          aria-invalid={Boolean(usernameError)}
          autoCapitalize="none"
          autoComplete="username"
          autoFocus
          onChange={(event) => setUsername(event.target.value)}
          spellCheck={false}
          value={username}
        />
      </Field>
      <Field label="Password" error={passwordError}>
        <input
          aria-invalid={Boolean(passwordError)}
          autoComplete="current-password"
          onChange={(event) => setPassword(event.target.value)}
          type="password"
          value={password}
        />
      </Field>
      {authError ? <div role="alert"><Callout tone="danger">{authError}</Callout></div> : null}
      <Button className="auth-submit" type="submit" variant="primary" disabled={authPending}>
        {authPending ? 'Signing in…' : 'Sign in'} <ArrowRight aria-hidden="true" size={17} />
      </Button>
    </form>
  </AuthFrame>
}
