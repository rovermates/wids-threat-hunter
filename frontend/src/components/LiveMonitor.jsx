import { useEffect, useState } from 'react';
import { Radio, Play, Square, ChevronDown } from 'lucide-react';
import { request, count } from '../api';
const initial = { bssid: '', ssid: '', security: 'any', channel: '' };
export default function LiveMonitor() {
  const [expanded, setExpanded] = useState(false);
  const [status, setStatus] = useState(null), [devices, setDevices] = useState(null);
  const [device, setDevice] = useState(''), [trusted, setTrusted] = useState([]);
  const [form, setForm] = useState(initial), [error, setError] = useState('');
  const [connectionError, setConnectionError] = useState('');
  const [requirements, setRequirements] = useState(null);
  const [busy, setBusy] = useState(false), [authorized, setAuthorized] = useState(false), [audit, setAudit] = useState([]);
  const active = ['starting', 'running', 'stopping'].includes(status?.status);
  const statusText = connectionError ? 'Status unavailable' : !status ? 'Checking status…' : ({
    idle: 'Not monitoring', starting: status.mode === 'replay' ? 'Starting replay…' : 'Starting monitoring…',
    running: status.mode === 'replay' ? 'Replay running' : 'Monitoring now',
    stopping: 'Stopping…', stopped: 'Stopped', completed: status.mode === 'replay' ? 'Replay completed' : 'Monitoring completed',
    failed: 'Monitoring failed',
  }[status.status] || 'Status unknown');
  useEffect(() => {
    let stopped = false, timer, requirementsTimer;
    const controller = new AbortController();
    async function poll() {
      try {
        const [data, registry] = await Promise.all([request('/live/status', { signal: controller.signal }), request('/live/trusted', { signal: controller.signal })]);
        if (!stopped) { setStatus(data); setTrusted(registry); setConnectionError(''); }
      }
      catch (e) { if (!stopped) setConnectionError('Live monitoring API is unavailable. Retrying…'); }
      finally { if (!stopped) timer = setTimeout(poll, 2000); }
    }
    poll();
    async function checkRequirements() {
      try {
        const data = await request('/live/requirements', { signal: controller.signal });
        if (!stopped) setRequirements(data);
      } catch (e) {
        if (!stopped) requirementsTimer = setTimeout(checkRequirements, 3000);
      }
    }
    checkRequirements();
    return () => { stopped = true; clearTimeout(timer); clearTimeout(requirementsTimer); controller.abort(); };
  }, []);
  async function act(action) { setBusy(true); setError(''); try { await action(); } catch (e) { setError(e.message); } finally { setBusy(false); } }
  async function start(mode) { setStatus(await request('/live/start', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ mode, interface: device, authorized, duration_seconds: 900 }) })); }
  async function save(e) {
    e.preventDefault(); await act(async () => {
      setTrusted(await request('/live/trusted', { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ ...form, channel: form.channel ? Number(form.channel) : null }) }));setForm(initial);
    });
  }
  return <section className="panel live-panel" aria-labelledby="live-heading">
    <div className="panel-heading"><h2 id="live-heading"><Radio size={18} /> Live monitoring</h2><div className="live-header-actions"><span role="status" aria-live="polite" className={`live-status ${connectionError || status?.status === 'failed' ? 'is-error' : active ? 'is-active' : ''}`}><span aria-hidden="true" className="live-status-dot" />{statusText}</span><button className="icon-button" aria-label={expanded ? 'Collapse live monitoring' : 'Expand live monitoring'} aria-expanded={expanded} aria-controls="live-monitor-body" onClick={() => setExpanded(value => !value)}><ChevronDown size={20} style={{ transform: expanded ? 'rotate(180deg)' : undefined }} /></button></div></div>
    <div id="live-monitor-body" className="live-body" hidden={!expanded}><p>Passive AP detection on the adapter’s current channel. Upload analysis below remains separate.</p>
      <div className="live-requirements" aria-label="Live detection requirements">
        <strong>Live detection requirements</strong>
        <p>Every computer needs TShark 4.4+, the bundled model, capture permissions, and a monitor-mode Wi-Fi adapter with radiotap support. Windows also needs Npcap with raw 802.11 support enabled.</p>
        {requirements ? <ul>{requirements.checks.map(c => <li key={c.name}><strong>{c.name}: {c.status === 'detected' ? 'Detected' : c.status === 'missing' ? 'Action needed' : 'Verify on this PC'}</strong><br />{c.detail}</li>)}</ul> : <p>System checks have not completed. The requirements above still apply.</p>}
        <p>A dedicated capture adapter is recommended. Monitoring covers its current channel and may interrupt Wi-Fi on that adapter. If disconnected afterward, reconnect through your system’s Wi-Fi settings. PCAP uploads remain available; replay needs TShark but no monitor-mode hardware.</p>
        <button className="text-button" disabled={busy || active} onClick={() => act(async () => setRequirements(await request('/live/requirements')))}>Recheck requirements</button>
        <span> · <a href="https://www.wireshark.org/download.html" target="_blank" rel="noreferrer">Wireshark / TShark</a> · <a href="https://npcap.com/#download" target="_blank" rel="noreferrer">Npcap for Windows</a></span>
      </div>
      <div className="live-controls">
        <button className="button secondary" disabled={busy || active} onClick={() => act(async () => setDevices(await request('/live/interfaces')))}>Check interfaces</button>
        <select aria-label="Capture interface" value={device} disabled={active} onChange={e => setDevice(e.target.value)}><option value="">Choose capture interface</option>{devices?.items.map(i => <option key={i.id} value={i.id}>{i.name}</option>)}</select>
        <button className="button primary" disabled={busy || active || !device || !authorized || requirements?.software_ready === false} onClick={() => act(() => start('live'))}><Play size={15} />Start live</button>
        <button className="button secondary" disabled={busy || active || !authorized} onClick={() => act(() => start('replay'))}>Replay sample PCAP</button>
        <button className="button secondary" disabled={busy || !active} onClick={() => act(async () => setStatus(await request('/live/stop', { method: 'POST' })))}><Square size={15} />Stop</button>
      </div>
      <label className="live-consent"><input type="checkbox" checked={authorized} onChange={e => setAuthorized(e.target.checked)} /> I am authorized to monitor this network. Sessions last 15 minutes. Use a dedicated adapter; monitor mode may interrupt its connection.</label>
      {devices?.warning && <p className="notice" role="status">{devices.warning}</p>}
      {connectionError && <p className="notice" role="status">{connectionError}</p>}
      {(error || status?.error) && <p className="notice error" role="alert">{error || status.error}</p>}
      {status?.mode === 'replay' && <p className="notice">Replay uses a bundled saved PCAP. It is not a scan of your current Wi-Fi.</p>}
      {!!status?.capture_quality?.rejected_frames && <p className="notice" role="status">{count(status.capture_quality.rejected_frames)} malformed frames rejected, not classified. Capture quality is reduced.</p>}
      <div className="live-stats"><span>{count(status?.packets)} Wi-Fi frames</span><span>{count(status?.advertisements)} advertisements</span><span>{count(status?.items.filter(a => a.confirmed && !a.stale).length)} current suspicions</span><span>{status?.last_batch_ms ?? '—'} ms last inference batch</span></div>
      {status && !status.advertisements && <p>No AP advertisements received. An empty feed does not establish that the network is safe.</p>}
      {!!status?.items.length && <div className="table-scroll"><table><thead><tr><th>SSID / BSSID</th><th>Channel / RSSI</th><th>Status</th><th>Evidence</th></tr></thead><tbody>{status.items.slice(0,100).map(a => <tr key={a.bssid}><td>{a.ssid || 'Hidden / unknown'}<br /><code>{a.bssid}</code></td><td>{a.channel ?? '—'} / {a.rssi ?? '—'} dBm</td><td>{a.stale ? 'Stale' : a.confirmed ? 'Confirmed suspicion' : a.evidence.length ? 'Observing suspicion' : 'No current suspicion'}{a.registered && ' · Registered'}</td><td>{a.evidence.join(', ') || '—'}<br />Model score: {a.score?.toFixed(3) ?? '—'}</td></tr>)}</tbody></table><p>Showing up to 100 APs. Full data: /api/live/status.</p></div>}
      <p className="live-note">{status?.score_note} A confirmed suspicion is an alert, not proof that an AP is unauthorized.</p>
      <details><summary>Trusted AP registry ({trusted.length})</summary><p>Enter administrator-verified details. Registered APs still undergo ML checks. Security checks distinguish open from privacy-enabled advertisements, not WPA versions. Stop monitoring before editing.</p>
        <form className="live-controls" onSubmit={save}>
          <input aria-label="Trusted SSID" placeholder="SSID" maxLength={32} required value={form.ssid} onChange={e => setForm({ ...form, ssid: e.target.value })} />
          <input aria-label="Trusted BSSID" placeholder="02:11:22:33:44:55" required value={form.bssid} onChange={e => setForm({ ...form, bssid: e.target.value })} />
          <select aria-label="Trusted security" value={form.security} onChange={e => setForm({ ...form, security: e.target.value })}><option value="any">Any security</option><option value="open">Open</option><option value="encrypted">Privacy enabled</option></select>
          <input aria-label="Trusted channel" type="number" min="1" max="233" placeholder="Channel (optional)" value={form.channel} onChange={e => setForm({ ...form, channel: e.target.value })} />
          <button className="button secondary" disabled={busy || active}>Save trusted AP</button>
        </form><ul>{trusted.map(a => <li key={a.bssid}>{a.ssid} · {a.bssid} · {a.security} <button className="text-button" disabled={busy || active} onClick={() => act(async () => setTrusted(await request(`/live/trusted/${a.bssid}`, { method: 'DELETE' })))}>Remove</button></li>)}</ul>
      </details>
      <details><summary>Audit log and containment</summary><p>{status?.containment.reason} No wireless disconnect frames are sent.</p><button className="button secondary" disabled={busy} onClick={() => act(async () => setAudit(await request('/live/audit')))}>Refresh audit log</button><ul>{audit.map(a => <li key={a.id}>{a.time} · {a.action}</li>)}</ul></details>
    </div>
  </section>;
}
