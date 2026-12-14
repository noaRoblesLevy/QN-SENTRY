// A small mirror of the backend's MITRE ATT&CK knowledge base (qnsentry/offensive/attack.py),
// so the dashboard can show each offensive step with its technique name, ATT&CK tactic,
// cyber kill chain stage and remediation. The step results carry only the technique id (e.g.
// "T1190"); the backend owns the authoritative copy (and the PDF report), this is read-only
// labelling for the live view (#106).

export type Technique = {
  id: string
  name: string
  // The ATT&CK tactic: the "why" of the matrix
  tactic: string
  // One of the seven Lockheed Martin cyber kill chain stages
  killChain: string
  // The blue-team half: how the lab owner would stop this step
  remediation: string
}

// The seven kill chain stages in order; a step's stage is placed on this line in the UI.
export const KILL_CHAIN = [
  'Reconnaissance',
  'Weaponization',
  'Delivery',
  'Exploitation',
  'Installation',
  'Command and Control',
  'Actions on Objectives',
] as const

const TECHNIQUES: Record<string, Technique> = {
  T1595: {
    id: 'T1595',
    name: 'Active Scanning',
    tactic: 'Reconnaissance',
    killChain: 'Reconnaissance',
    remediation:
      'Scanning a public service is not itself an intrusion and cannot be fully blocked, but reduce what it reveals: close ports that need not be public, put rate limiting in front of the edge, and alert on scan patterns.',
  },
  T1190: {
    id: 'T1190',
    name: 'Exploit Public-Facing Application',
    tactic: 'Initial Access',
    killChain: 'Exploitation',
    remediation:
      'Use parameterised queries (prepared statements) everywhere so input can never change the query; this single fix closes the SQL injection. Add input validation and run the database account with least privilege.',
  },
  T1110: {
    id: 'T1110',
    name: 'Brute Force',
    tactic: 'Credential Access',
    killChain: 'Exploitation',
    remediation:
      'Enforce strong, unique passwords and ban the default and common ones. Lock the account or add an increasing delay after a few failed attempts, and require multi-factor authentication.',
  },
  T1078: {
    id: 'T1078',
    name: 'Valid Accounts',
    tactic: 'Initial Access',
    killChain: 'Exploitation',
    remediation:
      'Credentials stolen earlier let an attacker log in normally. Rotate and revoke exposed credentials, require multi-factor authentication, and alert on logins that are new for the account.',
  },
  T1059: {
    id: 'T1059',
    name: 'Command and Scripting Interpreter',
    tactic: 'Execution',
    killChain: 'Exploitation',
    remediation:
      'Never pass user input to a shell or interpreter; use safe library calls with argument lists instead of a command string. Run the service as an unprivileged user in a sandbox.',
  },
  T1068: {
    id: 'T1068',
    name: 'Exploitation for Privilege Escalation',
    tactic: 'Privilege Escalation',
    killChain: 'Exploitation',
    remediation:
      'Patch the kernel and setuid binaries promptly, run services as unprivileged users, and use mandatory access control (AppArmor/SELinux) so a local exploit cannot reach root.',
  },
  T1046: {
    id: 'T1046',
    name: 'Network Service Discovery',
    tactic: 'Discovery',
    killChain: 'Actions on Objectives',
    remediation:
      'The portal should never fetch arbitrary internal URLs on request (an SSRF): allow-list the hosts the health check may reach and reject private address ranges. Segment the network.',
  },
  T1090: {
    id: 'T1090',
    name: 'Proxy: Internal Proxy',
    tactic: 'Command and Control',
    killChain: 'Command and Control',
    remediation:
      'Stop the edge host being usable as a relay: fix the SSRF (allow-list, block private ranges), and restrict egress so it can only talk to the internal services it genuinely needs.',
  },
  T1021: {
    id: 'T1021',
    name: 'Remote Services',
    tactic: 'Lateral Movement',
    killChain: 'Actions on Objectives',
    remediation:
      'Require multi-factor authentication and key-based access for SSH and other remote services, restrict which hosts may reach them, and segment the network.',
  },
  T1005: {
    id: 'T1005',
    name: 'Data from Local System',
    tactic: 'Collection',
    killChain: 'Actions on Objectives',
    remediation:
      'Apply least privilege and data minimisation so a compromised service can read only what it needs, encrypt sensitive data at rest, and monitor for unusual bulk reads.',
  },
}

/** The technique for an ATT&CK id, or a safe generic entry for an id the mirror does not know. */
export function technique(id: string): Technique {
  return (
    TECHNIQUES[id] ?? {
      id,
      name: id,
      tactic: 'Unknown',
      killChain: 'Actions on Objectives',
      remediation:
        'This technique is not in the dashboard knowledge base yet; see the PDF report for its remediation.',
    }
  )
}
