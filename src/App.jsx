import { useEffect, useMemo, useRef, useState } from 'react'
import {
  Activity, AlertTriangle, Bell, ChevronDown, ChevronRight, CircleHelp,
  Clock3, Download, Filter, LayoutDashboard, Menu, MonitorCog,
  RefreshCw, Search, Settings, ShieldAlert, TerminalSquare, X, Zap,
} from 'lucide-react'
import './App.css'

const seedAlerts = []

const severityMeta = {
  Critical: { color: '#b42318', bg: '#fee4e2' },
  High: { color: '#b54708', bg: '#ffead5' },
  Medium: { color: '#92610a', bg: '#fff1d6' },
  Low: { color: '#175cd3', bg: '#dbeafe' },
}

function classifyLog(raw) {
  const text = typeof raw === 'string' ? raw : JSON.stringify(raw)
  const lower = text.toLowerCase()
  let severity = 'Low'
  let score = 3
  const rule = typeof raw === 'object' && raw.rule ? raw.rule : 'Log event detected'
  if (/critical|ransomware|privilege escalation|brute force|malware|breach|encoded command/.test(lower)) {
    severity = 'Critical'; score = 14
  } else if (/fail(ed|ure)?|unauthoriz|denied|expired|exploit|power.?shell|privileged|certificate/.test(lower)) {
    severity = 'High'; score = 11
  } else if (/suspicious|warning|timeout|404|attachment|unusual/.test(lower)) {
    severity = 'Medium'; score = 7
  }

  return {
    id: `API-${Math.floor(1000 + Math.random() * 9000)}`,
    time: new Date().toLocaleTimeString([], { hour12: false }),
    agent: typeof raw === 'object' && raw.agent ? raw.agent : 'remote-source',
    source: typeof raw === 'object' && raw.source ? raw.source : 'Log API',
    rule,
    severity,
    score,
    status: 'Open',
    fix: severity === 'Critical'
      ? 'Isolate affected assets, preserve evidence, rotate exposed credentials, and start incident response.'
      : severity === 'High'
        ? 'Investigate the source, block malicious indicators, and remediate the affected configuration.'
        : severity === 'Medium'
          ? 'Validate the event, correlate nearby activity, and apply monitoring controls.'
          : 'Review the event for context and add to routine monitoring if behavior is expected.',
  }
}

function cisaVulnerabilityToAlert(vulnerability, index) {
  const ransomware = vulnerability.knownRansomwareCampaignUse === 'Known'
  const severity = ransomware ? 'Critical' : 'High'
  return {
    id: vulnerability.cveID || `CVE-${index + 1}`,
    time: vulnerability.dateAdded || new Date().toISOString().slice(0, 10),
    agent: `${vulnerability.vendorProject || 'Unknown vendor'} - ${vulnerability.product || 'Unknown product'}`,
    source: 'CISA KEV',
    rule: vulnerability.vulnerabilityName || 'Known exploited vulnerability',
    severity,
    score: ransomware ? 15 : 12,
    status: 'Open',
    fix: vulnerability.requiredAction || 'Apply the vendor security update and restrict exposure until remediation is complete.',
  }
}

function App() {
  const [activeEnvironment, setActiveEnvironment] = useState('CISA')
  const [environmentMenuOpen, setEnvironmentMenuOpen] = useState(false)
  const [alertsByEnvironment, setAlertsByEnvironment] = useState({
    CISA: seedAlerts,
    'Public logs': [],
    'AWS CloudTrail': [],
    'Azure Security': [],
    'Kubernetes Audit': [],
  })
  const alerts = alertsByEnvironment[activeEnvironment] || []
  const setAlerts = (updater) => {
    setAlertsByEnvironment((current) => ({
      ...current,
      [activeEnvironment]: typeof updater === 'function'
        ? updater(current[activeEnvironment] || [])
        : updater,
    }))
  }
  const [endpoint, setEndpoint] = useState('/api/cisa')
  const [showEndpoint, setShowEndpoint] = useState(false)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const [selected, setSelected] = useState(null)
  const [query, setQuery] = useState('')
  const [navOpen, setNavOpen] = useState(false)
  const [page, setPage] = useState(1)
  const [activeView, setActiveView] = useState('Threat hunting')
  const [dataSource, setDataSource] = useState('Loading public feed...')
  const [severityFilter, setSeverityFilter] = useState('All')
  const [chartRange, setChartRange] = useState('24 hours')
  const [chartMenuOpen, setChartMenuOpen] = useState(false)
  const [topPanel, setTopPanel] = useState(null)
  const [remediationOpen, setRemediationOpen] = useState(false)
  const [toast, setToast] = useState('')
  const [managementModal, setManagementModal] = useState(null)
  const [managementName, setManagementName] = useState('')
  const [managementUrl, setManagementUrl] = useState('')
  const [endpoints, setEndpoints] = useState([
    { id: 1, name: 'CISA KEV Catalog', url: '/api/cisa', type: 'Vulnerability feed', status: 'Connected' },
    { id: 2, name: 'Internal log service', url: 'https://logs.internal.example/api/events', type: 'Log API', status: 'Needs setup' },
  ])
  const [threatFeeds, setThreatFeeds] = useState([
    { id: 1, name: 'CISA Known Exploited Vulnerabilities', enabled: true, interval: '6 hours' },
    { id: 2, name: 'NVD CVE feed', enabled: true, interval: '24 hours' },
    { id: 3, name: 'MITRE ATT&CK', enabled: false, interval: '24 hours' },
  ])
  const [rules, setRules] = useState([
    { id: 1, name: 'Known exploited vulnerability', severity: 'Critical', enabled: true },
    { id: 2, name: 'Repeated authentication failures', severity: 'High', enabled: true },
    { id: 3, name: 'Privileged container execution', severity: 'High', enabled: true },
    { id: 4, name: 'Suspicious PowerShell command', severity: 'Critical', enabled: false },
  ])
  const [agents, setAgents] = useState([
    { id: 1, name: 'web-prod-01', platform: 'Linux', version: '4.9.2', status: 'Online', lastSeen: 'Just now' },
    { id: 2, name: 'db-primary', platform: 'Linux', version: '4.9.2', status: 'Online', lastSeen: '1 min ago' },
    { id: 3, name: 'win-endpoint-04', platform: 'Windows', version: '4.8.0', status: 'Offline', lastSeen: '18 min ago' },
  ])
  const [configuration, setConfiguration] = useState({
    retention: '30 days',
    refresh: '6 hours',
    notifications: true,
    webhook: '',
  })
  const tableRef = useRef(null)
  const searchRef = useRef(null)
  const pageSize = 5

  const filtered = useMemo(() => alerts.filter((alert) => (
    (severityFilter === 'All' || alert.severity === severityFilter) &&
    `${alert.agent} ${alert.rule} ${alert.source} ${alert.severity}`
      .toLowerCase().includes(query.toLowerCase())
  )), [alerts, query, severityFilter])
  const totalPages = Math.max(1, Math.ceil(filtered.length / pageSize))
  const currentPage = Math.min(page, totalPages)
  const visibleAlerts = filtered.slice((currentPage - 1) * pageSize, currentPage * pageSize)
  const criticalCount = alerts.filter((alert) => alert.severity === 'Critical').length
  const highCount = alerts.filter((alert) => alert.severity === 'High').length

  async function loadPublicFeed() {
    setLoading(true)
    setError('')
    try {
      const liveResponse = await fetch('/api/cisa')
      if (liveResponse.ok) {
        const data = await liveResponse.json()
        const publicAlerts = (data.vulnerabilities || []).slice(0, 20).map(cisaVulnerabilityToAlert)
        setAlerts(publicAlerts)
        setDataSource(`CISA KEV feed · ${data.catalogVersion || 'live catalog'}`)
        setPage(1)
        return
      }
      throw new Error('Live CISA feed unavailable')
    } catch {
      try {
        const fallbackResponse = await fetch('/sample-vulnerabilities.json')
        if (!fallbackResponse.ok) throw new Error('Sample feed unavailable')
        const data = await fallbackResponse.json()
        setAlerts(data.map(cisaVulnerabilityToAlert))
        setDataSource('Bundled public CISA/CVE sample')
        setPage(1)
      } catch (fallbackError) {
        setError(fallbackError.message)
      }
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    loadPublicFeed()
  }, [])

  async function switchEnvironment(environment) {
    setActiveEnvironment(environment)
    setEnvironmentMenuOpen(false)
    setSeverityFilter('All')
    setQuery('')
    setPage(1)
    setSelected(null)
    setTopPanel(null)
    if (environment === 'CISA') {
      if ((alertsByEnvironment.CISA || []).length === 0) loadPublicFeed()
      else setDataSource(`CISA KEV feed · ${alertsByEnvironment.CISA.length} loaded`)
    } else if (environment === 'Public logs') {
      setLoading(true)
      try {
        const response = await fetch('/sample-public-logs.json')
        if (!response.ok) throw new Error('Public log sample unavailable')
        const logs = await response.json()
        setAlertsByEnvironment((current) => ({ ...current, 'Public logs': logs }))
        setDataSource('Public Apache/Nginx/Windows sample logs')
      } catch (switchError) {
        setError(switchError.message)
      } finally {
        setLoading(false)
      }
    } else {
      const environmentFiles = {
        'AWS CloudTrail': ['/sample-cloudtrail.json', 'AWS CloudTrail public security events'],
        'Azure Security': ['/sample-azure-security.json', 'Microsoft Azure public security events'],
        'Kubernetes Audit': ['/sample-kubernetes-audit.json', 'Kubernetes public audit events'],
      }
      const [file, label] = environmentFiles[environment]
      setLoading(true)
      try {
        const response = await fetch(file)
        if (!response.ok) throw new Error(`${environment} sample unavailable`)
        const logs = await response.json()
        setAlertsByEnvironment((current) => ({ ...current, [environment]: logs }))
        setDataSource(label)
      } catch (switchError) {
        setError(switchError.message)
      } finally {
        setLoading(false)
      }
    }
  }

  async function fetchLogs() {
    setLoading(true)
    setError('')
    try {
      const response = await fetch(endpoint)
      if (!response.ok) throw new Error(`Endpoint returned ${response.status}`)
      const data = await response.json()
      const records = Array.isArray(data)
        ? data
        : data.vulnerabilities
          ? data.vulnerabilities
          : data.logs || data.events || data.alerts || [data]
      const analyzed = data.vulnerabilities
        ? records.slice(0, 50).map(cisaVulnerabilityToAlert)
        : records.slice(0, 50).map(classifyLog)
      setAlerts((current) => [...analyzed, ...current])
      setDataSource(endpoint.includes('cisa') ? 'CISA Known Exploited Vulnerabilities' : 'Custom log endpoint')
      setPage(1)
      setShowEndpoint(false)
    } catch (err) {
      setError(err.message === 'Failed to fetch'
        ? 'Unable to reach endpoint. Check the URL and CORS policy.'
        : err.message)
    } finally {
      setLoading(false)
    }
  }

  function refresh() {
    if (activeEnvironment === 'CISA') loadPublicFeed()
    else switchEnvironment(activeEnvironment)
  }

  function navigate(view) {
    setActiveView(view)
    setNavOpen(false)
  }

  function showSeverity(severity) {
    navigate('Threat hunting')
    setSeverityFilter(severity)
    setQuery('')
    setPage(1)
    setTimeout(() => tableRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' }), 0)
  }

  function showActiveVulnerabilities() {
    showSeverity('All')
  }

  function exportAlerts() {
    const header = ['ID', 'Rule', 'Severity', 'Agent', 'Source', 'Time', 'Status']
    const rows = filtered.map((alert) => [
      alert.id, alert.rule, alert.severity, alert.agent, alert.source, alert.time, alert.status,
    ])
    const csv = [header, ...rows]
      .map((row) => row.map((value) => `"${String(value).replaceAll('"', '""')}"`).join(','))
      .join('\n')
    const url = URL.createObjectURL(new Blob([csv], { type: 'text/csv;charset=utf-8' }))
    const anchor = document.createElement('a')
    anchor.href = url
    anchor.download = `sentineliq-${activeEnvironment.toLowerCase().replaceAll(' ', '-')}.csv`
    anchor.click()
    URL.revokeObjectURL(url)
  }

  function showToast(message) {
    setToast(message)
    window.clearTimeout(window.__sentineliqToast)
    window.__sentineliqToast = window.setTimeout(() => setToast(''), 2600)
  }

  async function copyRemediation() {
    if (!selected) return
    try {
      await navigator.clipboard.writeText(selected.fix)
      showToast('Remediation copied to clipboard')
    } catch {
      showToast('Clipboard access is unavailable')
    }
  }

  function markResolved() {
    if (!selected) return
    setAlerts((current) => current.map((alert) => (
      alert.id === selected.id ? { ...alert, status: 'Resolved' } : alert
    )))
    setSelected((current) => current ? { ...current, status: 'Resolved' } : current)
    setRemediationOpen(false)
    showToast(`${selected.id} marked as resolved`)
  }

  function openManagementModal(type) {
    setManagementModal(type)
    setManagementName('')
    setManagementUrl('')
  }

  function saveManagementItem() {
    const name = managementName.trim()
    if (!name) return
    if (managementModal === 'endpoint') {
      setEndpoints((current) => [...current, {
        id: Date.now(), name, url: managementUrl.trim() || 'Not configured',
        type: 'Custom endpoint', status: 'Needs setup',
      }])
    } else if (managementModal === 'feed') {
      setThreatFeeds((current) => [...current, {
        id: Date.now(), name, enabled: true, interval: '24 hours',
      }])
    } else if (managementModal === 'rule') {
      setRules((current) => [...current, {
        id: Date.now(), name, severity: 'Medium', enabled: true,
      }])
    } else if (managementModal === 'agent') {
      setAgents((current) => [...current, {
        id: Date.now(), name, platform: 'Unknown', version: 'Pending',
        status: 'Pending', lastSeen: 'Never',
      }])
    }
    setManagementModal(null)
    showToast(`${managementModal || 'Item'} added`)
  }

  return (
    <div className="app-shell">
      <aside className={`sidebar ${navOpen ? 'open' : ''}`}>
        <div className="brand">
          <div className="brand-mark"><ShieldAlert size={22} /></div>
          <span>SENTINELIQ</span>
          <button className="close-nav" onClick={() => setNavOpen(false)}><X size={18} /></button>
        </div>
        <nav>
          <p className="nav-label">Overview</p>
          <button className={`nav-item ${activeView === 'Threat hunting' ? 'active' : ''}`} onClick={() => navigate('Threat hunting')}><LayoutDashboard size={17} />Threat hunting</button>
          <button className={`nav-item ${activeView === 'Endpoints' ? 'active' : ''}`} onClick={() => navigate('Endpoints')}><MonitorCog size={17} />Endpoints</button>
          <button className={`nav-item ${activeView === 'Threat intelligence' ? 'active' : ''}`} onClick={() => navigate('Threat intelligence')}><Activity size={17} />Threat intelligence</button>
          <p className="nav-label">Management</p>
          <button className={`nav-item ${activeView === 'Rules' ? 'active' : ''}`} onClick={() => navigate('Rules')}><ShieldAlert size={17} />Rules</button>
          <button className={`nav-item ${activeView === 'Agents' ? 'active' : ''}`} onClick={() => navigate('Agents')}><TerminalSquare size={17} />Agents</button>
          <button className={`nav-item ${activeView === 'Configuration' ? 'active' : ''}`} onClick={() => navigate('Configuration')}><Settings size={17} />Configuration</button>
        </nav>
        <div className="cluster-status">
          <span className="status-dot"></span>
          <div><small>Cluster status</small><strong>Healthy</strong></div>
          <ChevronRight size={16} />
        </div>
      </aside>

      <main>
        <header className="topbar">
          <button className="menu-btn" onClick={() => setNavOpen(true)}><Menu size={20} /></button>
          <div className="environment-control">
            <button className="environment-button" onClick={() => setEnvironmentMenuOpen((open) => !open)} aria-label="Switch environment">
              <span className={`environment-dot ${activeEnvironment === 'CISA' ? 'cisa' : 'logs'}`}></span>
              <span><small>Environment</small><strong>{activeEnvironment}</strong></span>
              <ChevronDown size={14}/>
            </button>
            {environmentMenuOpen && (
              <div className="environment-menu">
                {['CISA', 'Public logs', 'AWS CloudTrail', 'Azure Security', 'Kubernetes Audit'].map((environment) => (
                  <button key={environment} className={activeEnvironment === environment ? 'selected' : ''} onClick={() => switchEnvironment(environment)}>
                    <span className={`environment-dot ${environment === 'CISA' ? 'cisa' : 'logs'}`}></span>
                    <div>
                      <strong>{environment}</strong>
                      <small>
                        {environment === 'CISA' ? 'Known exploited vulnerabilities'
                          : environment === 'Public logs' ? 'Apache, Nginx, Windows and databases'
                            : environment === 'AWS CloudTrail' ? 'IAM and AWS API activity'
                              : environment === 'Azure Security' ? 'Identity and Azure resource activity'
                                : 'Pods, roles and cluster activity'}
                      </small>
                    </div>
                  </button>
                ))}
              </div>
            )}
          </div>
          <div className="breadcrumbs">
            <button type="button" className="breadcrumb-button" onClick={() => navigate('Threat hunting')}>Security events</button>
            <ChevronRight size={14}/><strong>{activeView}</strong>
          </div>
          <div className="top-actions">
            <button className="icon-btn" aria-label="Search vulnerabilities" onClick={() => {
              navigate('Threat hunting')
              setTimeout(() => searchRef.current?.focus(), 0)
            }}><Search size={18}/></button>
            <button className="icon-btn notification" aria-label="Notifications" onClick={() => setTopPanel(topPanel === 'notifications' ? null : 'notifications')}><Bell size={18}/><i /></button>
            <button className="icon-btn" aria-label="Help" onClick={() => setTopPanel(topPanel === 'help' ? null : 'help')}><CircleHelp size={18}/></button>
            <button className="avatar" aria-label="Open profile menu" onClick={() => setTopPanel(topPanel === 'profile' ? null : 'profile')}>VS</button>
          </div>
          {topPanel && (
            <div className="top-popover">
              {topPanel === 'notifications' && (
                <>
                  <div className="popover-head"><strong>Notifications</strong><button onClick={() => setTopPanel(null)}><X size={15}/></button></div>
                  <button className="popover-item" onClick={() => { showSeverity('Critical'); setTopPanel(null) }}><AlertTriangle size={15}/><div><strong>{criticalCount} critical vulnerabilities</strong><span>Requires immediate review</span></div></button>
                  <button className="popover-item" onClick={() => { navigate('Agents'); setTopPanel(null) }}><MonitorCog size={15}/><div><strong>42 agents operational</strong><span>Cluster health is healthy</span></div></button>
                </>
              )}
              {topPanel === 'help' && (
                <>
                  <div className="popover-head"><strong>SentinelIQ help</strong><button onClick={() => setTopPanel(null)}><X size={15}/></button></div>
                  <button className="popover-item" onClick={() => { navigate('Threat intelligence'); setTopPanel(null) }}><CircleHelp size={15}/><div><strong>Using the dashboard</strong><span>Search, filter, and remediate findings</span></div></button>
                </>
              )}
              {topPanel === 'profile' && (
                <>
                  <div className="popover-head"><strong>Vishal Shukla</strong><button onClick={() => setTopPanel(null)}><X size={15}/></button></div>
                  <button className="popover-item" onClick={() => { navigate('Configuration'); setTopPanel(null) }}><Settings size={15}/><div><strong>Account settings</strong><span>Manage dashboard preferences</span></div></button>
                </>
              )}
            </div>
          )}
        </header>

        <div className="content">
          <div className="page-heading">
            <div>
              <h1>{activeView}</h1>
              <p>{activeView === 'Threat hunting'
                ? `${dataSource} · Real-time vulnerability risk analysis`
                : `Manage ${activeView.toLowerCase()} and security operations`}</p>
            </div>
            <div className="heading-actions">
              <button className="secondary-btn" onClick={refresh}><RefreshCw size={15} className={loading ? 'spin' : ''}/>Refresh</button>
              <button className="primary-btn" onClick={() => setShowEndpoint(true)}>Connect endpoint</button>
            </div>
          </div>
          {activeView !== 'Threat hunting' ? (
            <section className="panel management-view">
              <div className="management-head">
                <div>
                  <h2>{activeView}</h2>
                  <p>
                    {activeView === 'Endpoints' && `${endpoints.length} configured endpoints`}
                    {activeView === 'Threat intelligence' && `${threatFeeds.filter((feed) => feed.enabled).length} feeds enabled`}
                    {activeView === 'Rules' && `${rules.filter((rule) => rule.enabled).length} detection rules enabled`}
                    {activeView === 'Agents' && `${agents.filter((agent) => agent.status === 'Online').length} of ${agents.length} agents online`}
                    {activeView === 'Configuration' && 'System and integration preferences'}
                  </p>
                </div>
                {activeView !== 'Configuration' && (
                  <button className="primary-btn" onClick={() => openManagementModal(
                    activeView === 'Endpoints' ? 'endpoint'
                      : activeView === 'Threat intelligence' ? 'feed'
                        : activeView === 'Rules' ? 'rule'
                          : 'agent'
                  )}>Add {activeView === 'Threat intelligence' ? 'feed' : activeView === 'Endpoints' ? 'endpoint' : activeView.slice(0, -1).toLowerCase()}</button>
                )}
              </div>

              {activeView === 'Endpoints' && (
                <div className="management-list">
                  {endpoints.map((item) => (
                    <div className="management-row" key={item.id}>
                      <div className="resource-icon"><MonitorCog size={17}/></div>
                      <div className="resource-main"><strong>{item.name}</strong><span>{item.url}</span></div>
                      <span className="resource-tag">{item.type}</span>
                      <span className={`status ${item.status === 'Connected' ? 'resolved' : 'investigating'}`}>{item.status}</span>
                      <button className="icon-btn bordered" aria-label={`Remove ${item.name}`} onClick={() => setEndpoints((current) => current.filter((row) => row.id !== item.id))}><X size={15}/></button>
                    </div>
                  ))}
                </div>
              )}

              {activeView === 'Threat intelligence' && (
                <div className="management-list">
                  {threatFeeds.map((feed) => (
                    <div className="management-row" key={feed.id}>
                      <div className="resource-icon"><Activity size={17}/></div>
                      <div className="resource-main"><strong>{feed.name}</strong><span>Refresh every {feed.interval}</span></div>
                      <button className={`toggle ${feed.enabled ? 'on' : ''}`} aria-label={`Toggle ${feed.name}`} onClick={() => setThreatFeeds((current) => current.map((row) => row.id === feed.id ? { ...row, enabled: !row.enabled } : row))}><i /></button>
                    </div>
                  ))}
                </div>
              )}

              {activeView === 'Rules' && (
                <div className="management-list">
                  {rules.map((rule) => (
                    <div className="management-row" key={rule.id}>
                      <div className="resource-icon"><ShieldAlert size={17}/></div>
                      <div className="resource-main"><strong>{rule.name}</strong><span>{rule.severity} severity detection</span></div>
                      <button className={`toggle ${rule.enabled ? 'on' : ''}`} aria-label={`Toggle ${rule.name}`} onClick={() => setRules((current) => current.map((row) => row.id === rule.id ? { ...row, enabled: !row.enabled } : row))}><i /></button>
                    </div>
                  ))}
                </div>
              )}

              {activeView === 'Agents' && (
                <div className="management-list">
                  {agents.map((agent) => (
                    <div className="management-row" key={agent.id}>
                      <div className="resource-icon"><TerminalSquare size={17}/></div>
                      <div className="resource-main"><strong>{agent.name}</strong><span>{agent.platform} · Agent {agent.version} · Seen {agent.lastSeen}</span></div>
                      <span className={`status ${agent.status === 'Online' ? 'resolved' : 'investigating'}`}>{agent.status}</span>
                      <button className="secondary-btn" onClick={() => showToast(`${agent.name} selected for inspection`)}>Inspect</button>
                    </div>
                  ))}
                </div>
              )}

              {activeView === 'Configuration' && (
                <div className="configuration-grid">
                  <label>Alert retention
                    <select value={configuration.retention} onChange={(e) => setConfiguration((current) => ({ ...current, retention: e.target.value }))}>
                      <option>7 days</option><option>30 days</option><option>90 days</option><option>1 year</option>
                    </select>
                  </label>
                  <label>Feed refresh interval
                    <select value={configuration.refresh} onChange={(e) => setConfiguration((current) => ({ ...current, refresh: e.target.value }))}>
                      <option>1 hour</option><option>6 hours</option><option>12 hours</option><option>24 hours</option>
                    </select>
                  </label>
                  <label>Notification webhook
                    <input value={configuration.webhook} onChange={(e) => setConfiguration((current) => ({ ...current, webhook: e.target.value }))} placeholder="https://hooks.example.com/security"/>
                  </label>
                  <label className="switch-label">Email notifications
                    <button className={`toggle ${configuration.notifications ? 'on' : ''}`} onClick={() => setConfiguration((current) => ({ ...current, notifications: !current.notifications }))}><i /></button>
                  </label>
                  <div className="configuration-actions">
                    <button className="secondary-btn" onClick={() => setConfiguration({ retention: '30 days', refresh: '6 hours', notifications: true, webhook: '' })}>Reset</button>
                    <button className="primary-btn" onClick={() => showToast('Configuration saved')}>Save configuration</button>
                  </div>
                </div>
              )}
            </section>
          ) : (
          <>
          <section className="metrics">
            <article className="metric-card" role="button" tabIndex={0} onClick={showActiveVulnerabilities} onKeyDown={(event) => event.key === 'Enter' && showActiveVulnerabilities()}><div className="metric-icon red"><ShieldAlert size={19}/></div><div><p>{activeEnvironment === 'CISA' ? 'Active vulnerabilities' : 'Active log findings'}</p><h2>{alerts.length}</h2><span className="up">Environment <em>loaded</em></span></div></article>
            <article className="metric-card" role="button" tabIndex={0} onClick={() => showSeverity('Critical')} onKeyDown={(event) => event.key === 'Enter' && showSeverity('Critical')}><div className="metric-icon orange"><AlertTriangle size={19}/></div><div><p>Critical severity</p><h2>{criticalCount}</h2><span className="down">Known exploited <em>risks</em></span></div></article>
            <article className="metric-card" role="button" tabIndex={0} onClick={() => navigate('Endpoints')} onKeyDown={(event) => event.key === 'Enter' && navigate('Endpoints')}><div className="metric-icon blue"><MonitorCog size={19}/></div><div><p>Affected vendors</p><h2>{new Set(alerts.map((alert) => alert.agent.split(' - ')[0])).size}</h2><span className="healthy">● Catalog available</span></div></article>
            <article className="metric-card" role="button" tabIndex={0} onClick={() => showSeverity('High')} onKeyDown={(event) => event.key === 'Enter' && showSeverity('High')}><div className="metric-icon purple"><Zap size={19}/></div><div><p>High severity</p><h2>{highCount}</h2><span className="up">Requires <em>action</em></span></div></article>
          </section>

          <section className="dashboard-grid">
            <article className="panel chart-panel">
              <div className="panel-head">
                <div><h3>Alert activity</h3><p>Events over the last 24 hours</p></div>
                <div className="range-control">
                  <button className="time-btn" onClick={() => setChartMenuOpen((open) => !open)}>{chartRange} <ChevronDown size={14}/></button>
                  {chartMenuOpen && (
                    <div className="range-menu">
                      {['24 hours', '7 days', '30 days'].map((range) => (
                        <button key={range} className={chartRange === range ? 'selected' : ''} onClick={() => { setChartRange(range); setChartMenuOpen(false); showToast(`Chart range changed to ${range}`) }}>{range}</button>
                      ))}
                    </div>
                  )}
                </div>
              </div>
              <div className="chart">
                <div className="y-labels"><span>120</span><span>90</span><span>60</span><span>30</span><span>0</span></div>
                <div className="plot">
                  <div className="grid-lines"><i/><i/><i/><i/><i/></div>
                  <svg viewBox="0 0 700 180" preserveAspectRatio="none" aria-label="Alert activity chart">
                    <defs>
                      <linearGradient id="area" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="0%" stopColor="#0b64d6" stopOpacity=".18"/>
                        <stop offset="100%" stopColor="#0b64d6" stopOpacity="0"/>
                      </linearGradient>
                    </defs>
                    <path d="M0 142 C45 138 55 118 90 122 S145 154 180 118 S235 60 270 94 S325 150 360 123 S420 75 455 83 S505 112 540 67 S605 50 630 58 S675 42 700 48 L700 180 L0 180 Z" fill="url(#area)"/>
                    <path d="M0 142 C45 138 55 118 90 122 S145 154 180 118 S235 60 270 94 S325 150 360 123 S420 75 455 83 S505 112 540 67 S605 50 630 58 S675 42 700 48" fill="none" stroke="#0b64d6" strokeWidth="3"/>
                    <circle cx="540" cy="67" r="5" fill="#fff" stroke="#0b64d6" strokeWidth="3"/>
                  </svg>
                  <div className="tooltip"><strong>94 alerts</strong><span>18:00</span></div>
                  <div className="x-labels"><span>00:00</span><span>04:00</span><span>08:00</span><span>12:00</span><span>16:00</span><span>20:00</span><span>24:00</span></div>
                </div>
              </div>
            </article>

            <article className="panel severity-panel">
              <div className="panel-head"><div><h3>Severity distribution</h3><p>Alerts by severity</p></div></div>
              <div className="donut-wrap">
                <div className="donut"><div><strong>{alerts.length}</strong><span>Total vulnerabilities</span></div></div>
              </div>
              <div className="legend">
                <button type="button" onClick={() => showSeverity('Critical')}><i className="critical"/><span>Critical</span><strong>{criticalCount}</strong></button>
                <button type="button" onClick={() => showSeverity('High')}><i className="high"/><span>High</span><strong>{highCount}</strong></button>
                <button type="button" onClick={() => showSeverity('Medium')}><i className="medium"/><span>Medium</span><strong>{alerts.filter((alert) => alert.severity === 'Medium').length}</strong></button>
                <button type="button" onClick={() => showSeverity('Low')}><i className="low"/><span>Low</span><strong>{alerts.filter((alert) => alert.severity === 'Low').length}</strong></button>
              </div>
            </article>
          </section>

          <section className="panel alerts-panel" ref={tableRef}>
            <div className="panel-head table-head">
              <div><h3>{severityFilter === 'All'
                ? (activeEnvironment === 'CISA' ? 'Active vulnerabilities' : 'Public log findings')
                : `${severityFilter} ${activeEnvironment === 'CISA' ? 'vulnerabilities' : 'log findings'}`}</h3><p>{severityFilter === 'All' ? `Latest events from ${activeEnvironment}` : `Filtered by ${severityFilter} severity`}</p></div>
              <div className="table-actions">
                <label className="search-box"><Search size={15}/><input ref={searchRef} value={query} onChange={(e) => { setQuery(e.target.value); setPage(1) }} placeholder="Search vulnerabilities"/></label>
                <button className="icon-btn bordered" aria-label="Cycle severity filter" title={`Filter: ${severityFilter}`} onClick={() => {
                  const levels = ['All', 'Critical', 'High', 'Medium', 'Low']
                  setSeverityFilter(levels[(levels.indexOf(severityFilter) + 1) % levels.length])
                  setPage(1)
                }}><Filter size={16}/></button>
                <button className="icon-btn bordered" aria-label="Download visible vulnerabilities" onClick={exportAlerts}><Download size={16}/></button>
              </div>
            </div>
            <div className="table-wrap">
              <table>
                <thead><tr><th>Alert</th><th>Severity</th><th>Agent</th><th>Source</th><th>Time</th><th>Status</th><th></th></tr></thead>
                <tbody>
                  {visibleAlerts.map((alert) => (
                    <tr key={alert.id} onClick={() => setSelected(alert)}>
                      <td><strong>{alert.rule}</strong><small>{alert.id}</small></td>
                      <td><span className="severity" style={{ color: severityMeta[alert.severity].color, background: severityMeta[alert.severity].bg }}>{alert.severity}</span></td>
                      <td>{alert.agent}</td>
                      <td>{alert.source}</td>
                      <td><Clock3 size={13}/>{alert.time}</td>
                      <td><span className={`status ${alert.status.toLowerCase()}`}>{alert.status}</span></td>
                      <td><ChevronRight size={16}/></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <div className="table-footer">
              <span>
                {filtered.length === 0
                  ? 'No alerts'
                  : `Showing ${(currentPage - 1) * pageSize + 1}-${Math.min(currentPage * pageSize, filtered.length)} of ${filtered.length} alerts`}
              </span>
              <div>
                <button disabled={currentPage === 1} onClick={() => setPage(currentPage - 1)}>‹</button>
                {Array.from({ length: totalPages }, (_, index) => index + 1).map((pageNumber) => (
                  <button
                    key={pageNumber}
                    className={currentPage === pageNumber ? 'page-active' : ''}
                    onClick={() => setPage(pageNumber)}
                  >
                    {pageNumber}
                  </button>
                ))}
                <button disabled={currentPage === totalPages} onClick={() => setPage(currentPage + 1)}>›</button>
              </div>
            </div>
          </section>
          </>
          )}
        </div>
      </main>

      {selected && <aside className="detail-drawer">
        <div className="drawer-head"><div><small>Alert details</small><strong>{selected.id}</strong></div><button onClick={() => setSelected(null)}><X size={18}/></button></div>
        <div className="drawer-content">
          <span className="severity large" style={{ color: severityMeta[selected.severity].color, background: severityMeta[selected.severity].bg }}>{selected.severity} · Score {selected.score}</span>
          <h3>{selected.rule}</h3>
          <div className="detail-grid"><div><span>Agent</span><strong>{selected.agent}</strong></div><div><span>Source</span><strong>{selected.source}</strong></div><div><span>Status</span><strong>{selected.status}</strong></div><div><span>Time</span><strong>{selected.time}</strong></div></div>
          <div className="fix-box"><div><Zap size={16}/><strong>Recommended fix</strong></div><p>{selected.fix}</p><button onClick={() => setRemediationOpen(true)}>View remediation steps</button></div>
        </div>
      </aside>}

      {showEndpoint && <div className="modal-backdrop" onMouseDown={(e) => e.target === e.currentTarget && setShowEndpoint(false)}>
        <div className="modal">
          <div className="modal-head"><div><h3>Connect log endpoint</h3><p>Fetch and analyze logs from a JSON API</p></div><button onClick={() => setShowEndpoint(false)}><X size={18}/></button></div>
          <label>Endpoint URL<input type="text" value={endpoint} onChange={(e) => setEndpoint(e.target.value)} placeholder="https://api.example.com/logs"/></label>
          <div className="public-feed-actions">
            <button className="secondary-btn" onClick={loadPublicFeed}>Load public CISA feed</button>
            <span>Publicly available: CISA Known Exploited Vulnerabilities Catalog</span>
          </div>
          {error && <div className="error-box"><AlertTriangle size={16}/>{error}</div>}
          <div className="modal-actions"><button className="secondary-btn" onClick={() => setShowEndpoint(false)}>Cancel</button><button className="primary-btn" disabled={!endpoint || loading} onClick={fetchLogs}>{loading ? 'Fetching...' : 'Fetch & analyze'}</button></div>
        </div>
      </div>}

      {managementModal && (
        <div className="modal-backdrop" onMouseDown={(e) => e.target === e.currentTarget && setManagementModal(null)}>
          <div className="modal">
            <div className="modal-head">
              <div><h3>Add {managementModal}</h3><p>Configure a new dashboard resource</p></div>
              <button onClick={() => setManagementModal(null)}><X size={18}/></button>
            </div>
            <label>Name<input value={managementName} onChange={(e) => setManagementName(e.target.value)} placeholder="Resource name"/></label>
            {(managementModal === 'endpoint' || managementModal === 'feed') && (
              <label>{managementModal === 'endpoint' ? 'Endpoint URL' : 'Feed URL'}<input value={managementUrl} onChange={(e) => setManagementUrl(e.target.value)} placeholder="https://example.com/data.json"/></label>
            )}
            <div className="modal-actions">
              <button className="secondary-btn" onClick={() => setManagementModal(null)}>Cancel</button>
              <button className="primary-btn" disabled={!managementName.trim()} onClick={saveManagementItem}>Add {managementModal}</button>
            </div>
          </div>
        </div>
      )}

      {remediationOpen && selected && (
        <div className="modal-backdrop" onMouseDown={(e) => e.target === e.currentTarget && setRemediationOpen(false)}>
          <div className="modal remediation-modal">
            <div className="modal-head"><div><h3>Remediation plan</h3><p>{selected.id} · {selected.rule}</p></div><button onClick={() => setRemediationOpen(false)}><X size={18}/></button></div>
            <ol className="remediation-steps">
              <li><strong>Contain exposure</strong><span>Isolate affected systems and restrict network access.</span></li>
              <li><strong>Apply the vendor fix</strong><span>{selected.fix}</span></li>
              <li><strong>Verify and monitor</strong><span>Confirm the vulnerable component is removed and review follow-up logs.</span></li>
            </ol>
            <div className="modal-actions">
              <button className="secondary-btn" onClick={copyRemediation}>Copy recommendation</button>
              <button className="primary-btn" onClick={markResolved}>Mark as resolved</button>
            </div>
          </div>
        </div>
      )}
      {toast && <div className="toast" role="status">{toast}</div>}
    </div>
  )
}

export default App
