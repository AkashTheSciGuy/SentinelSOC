import AuthGate from './AuthGate'
import { useEffect, useState } from 'react'
import './App.css'

type Verdict = 'suspicious' | 'benign' | 'inconclusive'

type Case = {
  id: number
  alert_id: number
  title: string
  severity: string
  status: string
  host: string
  username: string | null
  ip: string | null
  timestamp: string
  client: string
  assigned_to: string | null
  verdict: Verdict | null
  analyst_verdict: Verdict | null
  confidence: number | null
  closing_reason: string | null
}

type Evidence = {
  id: number
  source: string
  line_no: number
  timestamp: string
  raw: string
}

type Trace = {
  type: string
  name?: string
  message?: unknown
  proposal?: {
    summary: string
    evidence_ids: number[]
  }
}

type Run = {
  id: number
  model: string
  status: string
  token_count: number
  duration_ms: number
  trace: Trace[]
}

type Comment = {
  id: number
  author: string
  comment: string
  created_at: string
}

type History = {
  id: number
  actor: string
  action: string
  details: unknown
  created_at: string
}

type CaseDetail = Case & {
  evidence: Evidence[]
  runs: Run[]
  comments: Comment[]
  history: History[]
}

type Health = {
  status: string
  database: string
  events: number
  sources: number
  latest_event: string | null
  model: string
  runtime_status: string
  model_available: boolean
}

type Tab = 'queue' | 'reports' | 'health'
type DetailTab = 'overview' | 'evidence' | 'trace' | 'activity'

async function api<T>(
  url: string,
  body?: Record<string, unknown>,
): Promise<T> {
  const response = await fetch(url, body ? {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  } : undefined)

  if (!response.ok) {
    const data = await response.json().catch(() => null)
    throw new Error(
      typeof data?.detail === 'string'
        ? data.detail
        : `Request failed (${response.status})`,
    )
  }

  return response.json() as Promise<T>
}

function formatDate(value: string) {
  return new Date(value).toLocaleString()
}

function Badge({ value }: { value: string | null }) {
  return (
    <span className={`badge ${value || 'unknown'}`}>
      {value || 'Pending'}
    </span>
  )
}

export default function App() {
  return (
    <AuthGate>
      {username => <Dashboard username={username} />}
    </AuthGate>
  )
}

function Dashboard({ username }: { username: string }) {
  const [tab, setTab] = useState<Tab>('queue')
  const [detailTab, setDetailTab] = useState<DetailTab>('overview')
  const [cases, setCases] = useState<Case[]>([])
  const [health, setHealth] = useState<Health | null>(null)
  const [selected, setSelected] = useState<number | null>(null)
  const [detail, setDetail] = useState<CaseDetail | null>(null)
  const [search, setSearch] = useState('')
  const [filter, setFilter] = useState('all')
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [loading, setLoading] = useState(true)
  const [busy, setBusy] = useState(false)

  const analyst = username
  const [assignee, setAssignee] = useState('')
  const [comment, setComment] = useState('')
  const [reason, setReason] = useState('')
  const [closingReason, setClosingReason] = useState('')
  const [verdict, setVerdict] = useState<Verdict>('suspicious')

  const [clients, setClients] = useState<string[]>([])
  const [client, setClient] = useState('')
  const [dates, setDates] = useState<string[]>([])
  const [day, setDay] = useState('')

  async function refresh() {
    const [caseData, healthData] = await Promise.all([
      api<Case[]>('/api/cases'),
      api<Health>('/api/health'),
    ])

    setCases(caseData)
    setHealth(healthData)
  }

  useEffect(() => {
    refresh()
      .catch(e => setError(String(e)))
      .finally(() => setLoading(false))

    api<string[]>('/api/reports/clients')
      .then(items => {
        setClients(items)
        setClient(items[0] || '')
      })
      .catch(e => setError(String(e)))
  }, [])

  useEffect(() => {
    if (selected === null) return

    let active = true
    setDetail(null)
    setError('')

    api<CaseDetail>(`/api/cases/${selected}`)
      .then(data => {
        if (!active) return
        setDetail(data)
        setAssignee(data.assigned_to || '')
        setVerdict(data.verdict || 'suspicious')
      })
      .catch(e => {
        if (active) setError(String(e))
      })

    return () => { active = false }
  }, [selected])

  useEffect(() => {
    setDates([])
    setDay('')
    if (!client) return

    let active = true

    api<string[]>(
      `/api/reports/dates?client=${encodeURIComponent(client)}`,
    )
      .then(items => {
        if (!active) return
        setDates(items)
        setDay(items[0] || '')
      })
      .catch(e => {
        if (active) setError(String(e))
      })

    return () => { active = false }
  }, [client])

  async function action(
    endpoint: string,
    body: Record<string, unknown>,
    message: string,
  ) {
    if (!detail || busy) return

    const caseId = detail.id

    setBusy(true)
    setError('')
    setNotice('')

    try {
      await api(endpoint, body)
      const updated = await api<CaseDetail>(`/api/cases/${caseId}`)
      setDetail(updated)
      await refresh()
      setNotice(message)
      setComment('')
      setReason('')
      setClosingReason('')
    } catch (e) {
      setError(String(e))
    } finally {
      setBusy(false)
    }
  }

  function selectCase(id: number) {
    setSelected(id)
    setDetailTab('overview')
    setNotice('')
    setComment('')
    setReason('')
    setClosingReason('')
  }

  const filtered = cases.filter(item => {
    const text = [
      item.title, item.host, item.username,
      item.ip, item.client, item.id,
    ].join(' ').toLowerCase()

    return text.includes(search.toLowerCase()) &&
      (filter === 'all' || item.status === filter)
  })

  const latestRun = detail?.runs.find(run => run.status === 'triaged')
  const conclusion = latestRun?.trace.find(
    entry => entry.type === 'conclusion',
  )?.proposal

  const reportUrl =
    `/api/reports/daily?client=${encodeURIComponent(client)}` +
    `&day=${encodeURIComponent(day)}`

  const closed = detail?.status === 'closed'

  return (
    <div className="shell">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-icon">S</div>
          <div>
            <h2>SentinelSOC</h2>
            <small>Security Operations</small>
          </div>
        </div>

        <div className="nav-label">WORKSPACE</div>

        <nav>
          <button
            className={tab === 'queue' ? 'active' : ''}
            onClick={() => setTab('queue')}
          >
            Alert Queue
          </button>

          <button
            className={tab === 'reports' ? 'active' : ''}
            onClick={() => setTab('reports')}
          >
            Daily Reports
          </button>

          <button
            className={tab === 'health' ? 'active' : ''}
            onClick={() => setTab('health')}
          >
            System Health
          </button>
        </nav>

        <div className="sidebar-footer">
          <span className="online-dot" />
          Local deployment
          <small>Human-controlled investigations</small>
        </div>
      </aside>

      <main className="workspace">
        <header className="topbar">
          <div>
            <small className="eyebrow">SECURITY OPERATIONS CENTER</small>
            <h1>
              {tab === 'queue' ? 'Alert Management' :
                tab === 'reports' ? 'Daily Reports' : 'System Health'}
            </h1>
          </div>

          <button
            className="secondary"
            disabled={busy}
            onClick={() => refresh().catch(e => setError(String(e)))}
          >
            Refresh
          </button>
        </header>

        {error && <div className="error" role="alert">{error}</div>}
        {notice && <div className="notice" role="status">{notice}</div>}

        {tab === 'queue' && (
          <>
            <section className="metrics">
              {[
                ['Events ingested', health?.events.toLocaleString() || '0'],
                ['Total alerts', cases.length],
                ['Awaiting review', cases.filter(c =>
                  ['untriaged', 'triaged'].includes(c.status)).length],
                ['High severity', cases.filter(c => c.severity === 'high').length],
                ['Closed cases', cases.filter(c => c.status === 'closed').length],
              ].map(([label, value]) => (
                <article className="metric" key={label}>
                  <small>{label}</small>
                  <strong>{value}</strong>
                </article>
              ))}
            </section>

            <section className="panel">
              <div className="panel-heading">
                <div>
                  <h2>Detected Alerts</h2>
                  <small>{filtered.length} matching cases</small>
                </div>

                <div className="filters">
                  <input
                    placeholder="Search alerts..."
                    value={search}
                    onChange={e => setSearch(e.target.value)}
                  />

                  <select value={filter}
                    onChange={e => setFilter(e.target.value)}>
                    <option value="all">All statuses</option>
                    <option value="untriaged">Untriaged</option>
                    <option value="triaged">Triaged</option>
                    <option value="reviewed">Reviewed</option>
                    <option value="closed">Closed</option>
                  </select>
                </div>
              </div>

              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Case / Alert</th>
                      <th>Severity</th>
                      <th>Host</th>
                      <th>AI Verdict</th>
                      <th>Status</th>
                    </tr>
                  </thead>
                  <tbody>
                    {filtered.map(item => (
                      <tr key={item.id}
                        className={selected === item.id ? 'selected' : ''}>
                        <td>
                          <button className="text-button"
                            disabled={busy}
                            onClick={() => selectCase(item.id)}>
                            #{item.id} {item.title}
                          </button>
                          <small>{formatDate(item.timestamp)}</small>
                        </td>
                        <td><Badge value={item.severity} /></td>
                        <td>{item.host}<small>{item.ip || '-'}</small></td>
                        <td><Badge value={item.verdict} /></td>
                        <td><Badge value={item.status} /></td>
                      </tr>
                    ))}
                  </tbody>
                </table>

                {!filtered.length && (
                  <p className="empty">
                    {loading ? 'Loading alerts...' : 'No matching alerts.'}
                  </p>
                )}
              </div>
            </section>

            {selected !== null && !detail && (
              <section className="panel">Loading case...</section>
            )}

            {detail && (
              <section className="panel">
                <div className="panel-heading">
                  <div>
                    <small>CASE #{detail.id}</small>
                    <h2>{detail.title}</h2>
                    <small>{detail.client} / {detail.host}</small>
                  </div>
                  <Badge value={detail.status} />
                </div>

                <div className="tabs">
                  {(['overview', 'evidence', 'trace', 'activity'] as DetailTab[])
                    .map(item => (
                      <button key={item}
                        className={detailTab === item ? 'active' : ''}
                        onClick={() => setDetailTab(item)}>
                        {item}
                      </button>
                    ))}
                </div>

                {detailTab === 'overview' && (
                  <>
                    <div className="detail-grid">
                      <article className="subpanel">
                        <h3>AI Recommendation</h3>
                        <Badge value={detail.verdict} />
                        <p>Confidence: {
                          detail.confidence === null ? 'Unavailable' :
                            `${(detail.confidence * 100).toFixed(1)}%`
                        }</p>
                        <p>{conclusion?.summary || 'No AI summary available.'}</p>
                        <small>Model-reported confidence. Human review required.</small>
                      </article>

                      <article className="subpanel">
                        <h3>Case Information</h3>
                        <p>Host: {detail.host}</p>
                        <p>User: {detail.username || '-'}</p>
                        <p>IP address: {detail.ip || '-'}</p>
                        <p>Assigned to: {detail.assigned_to || 'Unassigned'}</p>
                        <p>Analyst verdict: <Badge value={detail.analyst_verdict} /></p>
                        {detail.closing_reason &&
                          <p>Closing reason: {detail.closing_reason}</p>}
                      </article>
                    </div>

                    {!closed && (
                      <fieldset disabled={busy}>
                        <legend>Analyst Workspace</legend>

			<label>Authenticated analyst
			  <input value={analyst} readOnly />
			</label>
                        <div className="form-row">
                          <label>Assign case
                            <input value={assignee}
                              onChange={e => setAssignee(e.target.value)}
                              placeholder="Analyst name" />
                          </label>
                          <button disabled={!assignee.trim() || !analyst.trim()}
                            onClick={() => action(
                              `/api/cases/${detail.id}/assign`,
                              { analyst, assigned_to: assignee },
                              'Case assigned.',
                            )}>Assign</button>
                        </div>

                        <label>Investigation comment
                          <textarea value={comment}
                            onChange={e => setComment(e.target.value)} />
                        </label>

                        <button disabled={!comment.trim() || !analyst.trim()}
                          onClick={() => action(
                            `/api/cases/${detail.id}/comments`,
                            { analyst, comment },
                            'Comment added.',
                          )}>Add Comment</button>

                        <hr />

                        <h3>Analyst Verdict</h3>

                        <label>Verdict
                          <select value={verdict}
                            onChange={e => setVerdict(e.target.value as Verdict)}>
                            <option value="suspicious">Suspicious</option>
                            <option value="benign">Benign</option>
                            <option value="inconclusive">Inconclusive</option>
                          </select>
                        </label>

                        <label>Review reason
                          <textarea value={reason}
                            onChange={e => setReason(e.target.value)}
                            placeholder="Required for overrides and manual reviews" />
                        </label>

                        <div className="actions">
                          <button
                            disabled={!detail.verdict || !analyst.trim()}
                            onClick={() => action(
                              `/api/cases/${detail.id}/review`,
                              { analyst, action: 'accept', reason },
                              'AI verdict accepted.',
                            )}>Accept AI Verdict</button>

                          <button className="secondary"
                            disabled={!detail.verdict ||
                              verdict === detail.verdict ||
                              !reason.trim() || !analyst.trim()}
                            onClick={() => action(
                              `/api/cases/${detail.id}/review`,
                              { analyst, action: 'override', verdict, reason },
                              'AI verdict overridden.',
                            )}>Override Verdict</button>

                          <button className="secondary"
                            disabled={!reason.trim() || !analyst.trim()}
                            onClick={() => action(
                              `/api/cases/${detail.id}/review`,
                              { analyst, action: 'manual', verdict, reason },
                              'Manual verdict recorded.',
                            )}>Manual Review</button>
                        </div>

                        {['untriaged', 'triaged'].includes(detail.status) && (
                          <button className="secondary"
                            onClick={() => action(
                              `/api/alerts/${detail.alert_id}/triage`,
                              {},
                              'Investigation run finished. Check its status and trace.',
                            )}>
                            Run AI Investigation
                          </button>
                        )}

                        <hr />

                        <label>Closing reason
                          <textarea value={closingReason}
                            onChange={e => setClosingReason(e.target.value)} />
                        </label>

                        <button className="danger"
                          disabled={!detail.analyst_verdict ||
                            !closingReason.trim() || !analyst.trim()}
                          onClick={() => {
                            if (window.confirm('Close this case?')) {
                              void action(
                                `/api/cases/${detail.id}/close`,
                                { analyst, reason: closingReason },
                                'Case closed.',
                              )
                            }
                          }}>Close Case</button>

                        {busy && <p>Processing request...</p>}
                      </fieldset>
                    )}
                  </>
                )}

                {detailTab === 'evidence' && (
                  <div className="timeline">
                    <h3>Evidence Timeline</h3>
                    {detail.evidence.map(event => (
                      <article className="timeline-item" key={event.id}
                        id={`event-${event.id}`}>
                        <small>{formatDate(event.timestamp)}</small>
                        <h4>Event #{event.id} - {event.source}</h4>
                        <small>Source record {event.line_no}</small>
                        <pre>{event.raw}</pre>
                      </article>
                    ))}
                    {!detail.evidence.length && <p>No evidence available.</p>}
                  </div>
                )}

                {detailTab === 'trace' && (
                  <div>
                    <h3>Agent Investigation Runs</h3>
                    {detail.runs.map(run => (
                      <details className="subpanel" key={run.id}>
                        <summary>
                          Run #{run.id} / {run.model} / {run.status}
                        </summary>
                        <p>{run.token_count} tokens | {
                          (run.duration_ms / 1000).toFixed(2)
                        } seconds</p>

                        {run.trace.map((entry, index) => (
                          <details className="trace-step" key={index}>
                            <summary>
                              Step {index + 1}: {entry.type}
                              {entry.name ? ` - ${entry.name}` : ''}
                            </summary>

                            {entry.proposal?.evidence_ids.map(id => (
                              <button key={id} className="text-button"
                                onClick={() => {
                                  setDetailTab('evidence')
                                  window.setTimeout(() => {
                                    document.getElementById(`event-${id}`)
                                      ?.scrollIntoView({ behavior: 'smooth' })
                                  }, 100)
                                }}>Evidence #{id} </button>
                            ))}

                            <pre>{JSON.stringify(entry, null, 2)}</pre>
                          </details>
                        ))}
                      </details>
                    ))}
                    {!detail.runs.length && <p>No investigation runs.</p>}
                  </div>
                )}

                {detailTab === 'activity' && (
                  <div className="detail-grid">
                    <div>
                      <h3>Analyst Comments</h3>
                      {detail.comments.map(item => (
                        <article className="subpanel" key={item.id}>
                          <strong>{item.author}</strong>
                          <small>{formatDate(item.created_at)}</small>
                          <p>{item.comment}</p>
                        </article>
                      ))}
                      {!detail.comments.length && <p>No comments yet.</p>}
                    </div>

                    <div>
                      <h3>Case History</h3>
                      {detail.history.map(item => (
                        <article className="subpanel" key={item.id}>
                          <strong>{item.action}</strong>
                          <small>{item.actor} / {formatDate(item.created_at)}</small>
                          <pre>{JSON.stringify(item.details, null, 2)}</pre>
                        </article>
                      ))}
                      {!detail.history.length && <p>No analyst activity yet.</p>}
                    </div>
                  </div>
                )}
              </section>
            )}
          </>
        )}

        {tab === 'reports' && (
          <section className="panel">
            <h2>Generate Daily Security Report</h2>
            <p>Select a client and UTC reporting date.</p>

            <label>Client
              <select value={client}
                onChange={e => setClient(e.target.value)}>
                {clients.map(item => (
                  <option key={item} value={item}>{item}</option>
                ))}
              </select>
            </label>

            <label>Reporting date
              <select value={day}
                onChange={e => setDay(e.target.value)}>
                {dates.map(item => (
                  <option key={item} value={item}>{item}</option>
                ))}
              </select>
            </label>

            {client && day ? (
              <div className="actions">
                <a className="button" href={reportUrl}
                  target="_blank" rel="noreferrer">View Report</a>
                <a className="button secondary"
                  href={`${reportUrl}&download=true`}>Download HTML</a>
              </div>
            ) : <p>No reporting dates available.</p>}
          </section>
        )}

        {tab === 'health' && (
          <section className="panel">
            <h2>System Health</h2>
            <div className="detail-grid">
              <article className="subpanel">
                <h3>Backend API</h3>
                <Badge value={health?.status || 'unknown'} />
              </article>
              <article className="subpanel">
<h3>Database and Ingestion</h3>
<Badge value={health?.database || 'unknown'} />
<p>{health?.events.toLocaleString() || '0'} stored events</p>
<p>Log sources: {health?.sources || 0}</p>
<p>
  Latest event: {
    health?.latest_event
      ? formatDate(health.latest_event)
      : 'No events'
  }
</p>
              </article>
              <article className="subpanel">
<h3>Model Runtime</h3>
<Badge value={health?.runtime_status || 'unknown'} />
<p>Model: {health?.model || 'Unknown'}</p>
<p>
  Model availability: {
    health?.model_available ? 'Installed' : 'Unavailable'
  }
</p>
              </article>
              <article className="subpanel">
                <h3>Deployment</h3>
                <p>Local security operations</p>
                <small>Authenticated analyst access enabled.</small>
              </article>
            </div>
          </section>
        )}
      </main>
    </div>
  )
}
