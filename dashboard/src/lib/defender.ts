// A mirror of the backend's defender view (qnsentry/offensive/defender.py, #109), the same way
// attack.ts mirrors attack.py: for each executed step, what a defender of the lab would have
// seen. The backend owns the authoritative copy (and the PDF report); keep the two in step.
//
// Looked up per step first and per ATT&CK technique second: two steps with one technique can look
// completely different in the logs (the SQL injection login bypass hides in a POST body, the
// UNION in the search is in the query string).

export type Visibility = 'logged' | 'partial' | 'not_logged'

export type DefenderView = {
  // Where the step shows up, with the ATT&CK data source id
  logSource: string
  // An example line the step leaves there
  example: string
  // The rule a defender would write to alert on it
  detection: string
  // How visible the step is with the lab's default logging
  visibility: Visibility
}

export const VISIBILITY_LABELS: Record<Visibility, string> = {
  logged: 'Logged',
  partial: 'Partly visible',
  not_logged: 'Not logged',
}

const IP = '203.0.113.7'
// Lines from the portal's real access log of a full run (14/12/2026), attacker address replaced
const access = (request: string, time: string) => `${IP} - - [${time}] "${request} HTTP/1.1" 200 -`
const SHELL = 'GET /admin/diagnostics?host=127.0.0.1;+echo+QNSENTRY-DIAG-OUTPUT;+'

// Keep in step with _BRUTE_FORCE_DETECTION in qnsentry/offensive/defender.py
const BRUTE_FORCE_DETECTION =
  'The portal answers a wrong password with 200, so failures do not stand out by status code. From the access log alone, alert on more than 3 POST /login requests from one address within 60 seconds: a common threshold of 10 would miss this run. Better, log failed logins in the application and alert on 3 failures for one account within 5 minutes, from any address.'

const LOGIN_BYPASS: DefenderView = {
  logSource: 'Web server access log (DS0015 Application Log)',
  example: access('POST /login', '14/Dec/2026 13:19:01'),
  detection:
    'The payload is in the POST body, which the access log does not record: the line is a normal login. Log logins in the application with the submitted username, and alert on quotes, comment markers or SQL keywords in a username, and on an admin login from a new address.',
  visibility: 'partial',
}
const UNION: DefenderView = {
  logSource: 'Web server access log (DS0015 Application Log)',
  example: access("GET /search?q=zzz'+UNION+SELECT+value,+name,+''+FROM+secrets+--+", '14/Dec/2026 13:19:03'),
  detection:
    "Alert on SQL keywords in a decoded query string (UNION SELECT, ' OR, --, /*), as in the SigmaHQ rule for SQL injection strings in access logs. No normal search contains UNION SELECT.",
  visibility: 'logged',
}
const GUESSING: DefenderView = {
  logSource: 'Web server access log (DS0015 Application Log)',
  example: `${access('POST /login', '14/Dec/2026 13:19:05')}  (x4 within 1 second: admin123 is the 4th guess)`,
  detection: BRUTE_FORCE_DETECTION,
  visibility: 'partial',
}
const COMMAND_INJECTION: DefenderView = {
  logSource: 'Web server access log (DS0015) and process creation (DS0009 Process)',
  example: access(`${SHELL}id`, '14/Dec/2026 13:19:06'),
  detection:
    'Alert on shell metacharacters in the host parameter of the diagnostics tool, and on a shell spawned by the web server that runs anything other than ping (auditd or Sysmon for Linux).',
  visibility: 'logged',
}
const SUDO: DefenderView = {
  logSource: 'Web server access log (DS0015); sudo in the auth log (DS0017 Command) only if forwarded',
  example: access(`${SHELL}sudo+/usr/local/bin/python3+-c+'import+os;+print(os.geteuid())'`, '14/Dec/2026 13:19:09'),
  detection:
    'Seen only because the escalation runs through the web shell: alert on sudo in any request parameter. The sudo line itself is lost (no syslog in the container); a reverse shell would leave no access-log line, so also forward auth logs or enable auditd.',
  visibility: 'logged',
}
const ROOT_LOOT: DefenderView = {
  logSource: 'Web server access log (DS0015); file access (DS0022 File) only with an auditd watch',
  example: access(`${SHELL}sudo+/usr/local/bin/python3+-c+"print(open('/root/flag.txt').read())"`, '14/Dec/2026 13:19:11'),
  detection:
    'Seen only because the read runs through the web shell: alert on paths under /root or /etc in any request parameter. The read itself leaves no trace: put an auditd watch (-w /root/flag.txt -p r) on sensitive files.',
  visibility: 'logged',
}
const DISCOVERY: DefenderView = {
  logSource: 'Web server access log (DS0015) and internal network traffic (DS0029 Network Traffic)',
  example: `${access('GET /admin/healthcheck?url=http://internal-host:80/', '14/Dec/2026 13:19:13')}  (12 health checks in 27 seconds: internal-host, intranet, backup, db on ports 80, 8000, 8080)`,
  detection:
    'Alert on the health check being called with a URL outside its fixed list, and on bursts of health checks to different hosts or ports. Alert on the portal connecting to an internal host it never talks to.',
  visibility: 'logged',
}
const INTERNAL_LOOT: DefenderView = {
  logSource: 'Web server access log (DS0015) and internal network traffic (DS0029 Network Traffic)',
  example: access('GET /admin/healthcheck?url=http://internal-host:8000/', '14/Dec/2026 13:19:41'),
  detection:
    "The internal host keeps no request log by design (GDPR), so the only trace is the portal's health-check line, identical to discovery. Log at the network layer and keep those logs centrally.",
  visibility: 'partial',
}

// Both the catalog name and the name the stored result uses, where they differ
const STEPS: Record<string, DefenderView> = {
  'SQL injection login bypass': LOGIN_BYPASS,
  'SQL injection data extraction': UNION,
  'SQL injection data exfiltration': UNION,
  'Admin password guessing': GUESSING,
  'Weak password guessing': GUESSING,
  'Command injection on the legacy diagnostics tool': COMMAND_INJECTION,
  'Privilege escalation via sudo misconfiguration': SUDO,
  'Root-only loot collection': ROOT_LOOT,
  'Internal service discovery through the portal': DISCOVERY,
  'Internal service discovery via the dev portal': DISCOVERY,
  'Internal loot collection through the portal': INTERNAL_LOOT,
  'Loot collection on the internal host via the portal': INTERNAL_LOOT,
}

const TECHNIQUES: Record<string, DefenderView> = {
  T1190: UNION,
  T1110: GUESSING,
  T1059: COMMAND_INJECTION,
  T1068: SUDO,
  T1005: ROOT_LOOT,
  T1046: DISCOVERY,
  T1090: INTERNAL_LOOT,
}

/** What a defender would see of a step, or a safe generic entry for one the mirror does not know. */
export function defenderView(stepName: string, techniqueId: string): DefenderView {
  return (
    STEPS[stepName] ??
    TECHNIQUES[techniqueId] ?? {
      logSource: 'Unknown',
      example: '',
      detection: 'This step is not in the dashboard defender knowledge base yet; see the PDF report.',
      visibility: 'not_logged',
    }
  )
}
