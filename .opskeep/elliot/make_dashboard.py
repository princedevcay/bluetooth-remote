"""Builds .opskeep/elliot/dashboard.html from security-baseline.yaml so the two never disagree.
Usage: python3 .opskeep/elliot/make_dashboard.py <digest> <approval-allows> <still-blocked> <deferred>"""
import html, sys, yaml

d = yaml.safe_load(open('security-baseline.yaml'))
dig, allows, blocked, deferred = sys.argv[1:5]
E = lambda s: html.escape(str(s))

def table(rows, head):
    return ('<table><tr>' + ''.join(f'<th>{h}</th>' for h in head) + '</tr>'
            + ''.join('<tr>' + ''.join(f'<td>{E(c)}</td>' for c in r) + '</tr>' for r in rows) + '</table>')

p, r, i = d['project'], d['risk'], d['project']['intake']
lc = d['lifecycle']
blockers = [x['id'] for x in d['decisions'] if x['blocks_approval'] and x['status'] in ('OPEN', 'DEFERRED')]
changes = d.get('changes') or []
sec = []
sec.append(('1. Overview, approval and locks', f'''
<p class="lead"><b>Constraint:</b> {E(i['constraint']['statement'])}</p>
<p><b>The relief:</b> a phone remote that only Caleb's paired phone can use. <b>The cost of getting it wrong:</b> whoever controls the remote controls a laptop that holds client credentials.</p>
<div class="kpis"><div><small>Version</small><b>{d['baseline_version']}</b></div><div><small>Risk</small><b>{r['tier']} / {r['mode']}</b></div><div><small>State</small><b>{lc['status']}</b></div><div><small>Development</small><b>{lc['development_lock']}</b></div><div><small>Deployment</small><b>{lc['deployment_lock']}</b></div><div><small>ASVS</small><b>{r['assurance']['asvs_level']}</b></div><div><small>SLSA build / source</small><b>{r['assurance']['slsa_build_level']} / {r['assurance']['slsa_source_level']} (deviation)</b></div><div><small>Blockers</small><b>{len(blockers)}</b></div></div>
<p><b>Why HIGH:</b></p><ul>{''.join(f'<li>{E(x)}</li>' for x in r['rationale'])}</ul>
<p><b>Bet:</b> We believe {E(i['bet']['belief'])}, so we are betting {E(i['bet']['wager'])} that this produces {E(i['bet']['expected_outcome'])}; we will watch {E(i['bet']['leading_indicator'])}.</p>
<p><b>Rejected paths:</b></p><ul>{''.join(f"<li><b>{E(o['option'])}</b>: {E(o['reason'])}</li>" for o in i['rejected_options'])}</ul>'''))
if changes:
    sec.append(('What changed in this version', ''.join(
        f'''<div class="chg"><h3>{E(c['id'])}: {E(c['summary'])} <span class="b">{E(c['security_impact'])} impact{' · material' if c.get('material') else ''}</span></h3>
<p><b>Before:</b> {E(c['old_rule'])}</p><p><b>Now:</b> {E(c['new_rule'])}</p><p><b>Why:</b> {E(c['reason'])}</p><p class="note">Affects {E(', '.join(c['targets']))}</p></div>''' for c in changes)))
sec.append(('2. Architecture, exposure and trust boundaries',
    table([(c['id'], c['name'], c['exposure'], c['provider']) for c in d['components']], ['ID', 'Component', 'Exposure', 'Where'])
    + table([(t['id'], t['name'], t['from'], ', '.join(t['to'])) for t in d['trust_boundaries']], ['ID', 'Boundary', 'From', 'To'])
    + "<p>Neither radio link is trusted: every message travels inside the app's own encrypted, authenticated channel over both Bluetooth and Wi-Fi.</p>"))
sec.append(('3. Data flows, storage and retention',
    table([(a['id'], a['name'], a['classification'], a['retention']) for a in d['assets']], ['ID', 'Asset', 'Class', 'Retention'])
    + table([(f['id'], f['name'], f['processing'], f['classification'], f['retention']) for f in d['data_flows']], ['ID', 'Flow', 'Processing', 'Class', 'Retention'])))
sec.append(('4. Identity and permission matrix', table([(x['id'], x['name'], x['type'], '; '.join(x['permissions']), '; '.join(x['forbidden_actions']), x['human_approval']) for x in d['identities']], ['ID', 'Identity', 'Type', 'May', 'Never', 'Human approval'])))
sec.append(('5. AI and agents', '<p><b>NOT APPLICABLE.</b> No model, agent, prompt or tool-calling in either app (CTL-AI-001). Adding any AI feature is a material change.</p>'))
sec.append(('6. Threat model', table([(t['id'], t['scenario'], t['likelihood'], t['impact'], ', '.join(t['control_ids']), t['residual_risk'], t['status']) for t in d['threats']], ['ID', 'Scenario', 'Likelihood', 'Impact', 'Controls', 'Residual', 'Status'])))
sec.append(('7. Controls (18 domains)', table([(c['id'], c['domain'], c['requirement'], c['status'], ', '.join(c.get('refs', []))) for c in d['controls']], ['ID', 'Domain', 'Requirement', 'Status', 'Standards refs']) + '<p class="note">Standards refs show topics covered, not conformance. Statuses are as recorded in the baseline.</p>'))
sec.append(('8. Gates', table([(g['id'], g['name'], g['stage'], 'yes' if g['blocking'] else 'no', ', '.join(g['control_ids']), g['status']) for g in d['gates']], ['ID', 'Gate', 'Stage', 'Blocks', 'Controls', 'Status'])))
sc = d['supply_chain']; vm = sc['vulnerability_management']
sec.append(('9. Supply chain', f'''<ul><li>SBOM: {sc['sbom']['format']} per app per release</li><li>Provenance: {E(sc['provenance']['details'])}</li><li>Dependencies: lockfiles required; scan blocks {sc['dependency_policy']['vulnerability_gate_severity']}+; {E(sc['dependency_policy']['update_automation'])}</li><li>Fix SLA: {vm['remediation_sla_days']} days. Triage: {E(vm['triage_method'])}</li><li><b>Deviation:</b> {E(r['assurance']['deviation_reason'])}</li></ul>'''))
sec.append(('10. Monitoring', f"<p>Provider: {d['monitoring']['handoff']['provider']} (local companion notifications; no external service).</p>" + table([(m['id'], m['name'], m['source'], m['threshold'], m['route']) for m in d['monitoring']['signals']], ['ID', 'Signal', 'Source', 'Threshold', 'Route'])))
rc = d['recovery']
sec.append(('11. Incident response, revocation and rollback', table([(k, v['status'], v.get('details') or v.get('reason', '')) for k, v in rc.items() if isinstance(v, dict)], ['Area', 'Status', 'Plan'])))
sec.append(('12. Regulatory context, decisions and approval',
    table([(x['regime'], x['status'], x['notes']) for x in p['regulatory_context']], ['Regime', 'Status', 'Notes'])
    + table([(x['id'], x['question'], x['required_decision'], 'yes' if x['blocks_approval'] else 'no', x['status']) for x in d['decisions']], ['ID', 'Question', 'Decision or need', 'Blocks approval', 'Status'])
    + f'''<div class="approve"><h3>What approving v{d['baseline_version']} would do</h3>
<p><b>Allows:</b> {E(allows)} (scope <code>{E(', '.join(d['approval']['scope']))}</code>).</p>
<p><b>Still blocked:</b> {E(blocked)}</p>
<p><b>Deferred:</b> {E(deferred)}</p>
<p><b>Accepting:</b> the SLSA build and source levels below the HIGH policy minimum, for the reason in section 9.</p>
<p>Design digest: <code>{dig}</code></p>
<p>To approve, reply in chat in your own words, for example: <b>"Approve baseline {d['baseline_version']} for development"</b>.</p></div>'''))
body = ''.join(f'<section><h2>{t}</h2>{c}</section>' for t, c in sec)
css = '''body{font:15px/1.5 system-ui,-apple-system,sans-serif;margin:0;background:#f4f6fa;color:#1c2333}main{max-width:1100px;margin:auto;padding:24px}h1{margin:0}section{background:#fff;border:1px solid #dde3ee;border-radius:12px;padding:18px 20px;margin:16px 0}h2{font-size:18px;margin-top:0}h3{font-size:16px}table{border-collapse:collapse;width:100%;margin:10px 0;font-size:13px}th,td{border-bottom:1px solid #e6eaf2;text-align:left;padding:6px 8px;vertical-align:top}th{background:#f0f3f9}.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:10px;margin:12px 0}.kpis div{background:#f0f4ff;border-radius:10px;padding:10px}.kpis small{display:block;color:#556079}.lead{font-size:17px}.approve{background:#eef4ff;border:2px solid #2563eb;border-radius:12px;padding:14px 18px;margin-top:14px}.chg{border-left:4px solid #2563eb;padding:4px 14px;margin:10px 0;background:#f7f9ff}.b{font-size:12px;background:#e6ecfa;border-radius:6px;padding:2px 6px;font-weight:600}.note{color:#556079;font-size:13px}code{font-size:12px;word-break:break-all}'''
out = f'<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Bluetooth Remote: Elliot security baseline {d["baseline_version"]}</title><style>{css}</style></head><body><main><p class="note">OPSKEEP ELLIOT · SECURITY DESIGN REVIEW</p><h1>Bluetooth Remote: security baseline {d["baseline_version"]}</h1><p>{E(p["purpose"])}</p>{body}</main></body></html>'
assert '—' not in out, 'em dash in dashboard'
open('.opskeep/elliot/dashboard.html', 'w').write(out)
print('wrote .opskeep/elliot/dashboard.html')
