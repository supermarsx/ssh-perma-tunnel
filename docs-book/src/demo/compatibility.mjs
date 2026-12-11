export const categories = Object.freeze({
  forwarding: 'Forwarding',
  connection: 'Connection & recovery',
  deployment: 'Deployment',
  visibility: 'Observability',
  access: 'Authentication & secrets',
  limits: 'When to choose something else',
});

export const verdicts = Object.freeze({
  supported: 'Supported',
  conditional: 'Needs setup',
  gap: 'Not a fit',
});

// Each row is a deployment scenario, not a live check of a host or release.
const catalog = [
  ["forwarding","supported","Reach a remote database from localhost","Forward a local TCP port to a PostgreSQL or MySQL endpoint reachable by your own SSH server.","Use a loopback listener; SPT carries TCP, not database authentication.","forwarding.html#local-tcp-forwarding","Postgres PostgreSQL MySQL 5432"],
  ["forwarding","conditional","Publish a reverse TCP forward","Ask the SSH server to listen on an approved port and relay it back to a service beside the SPT client.","The server must allow remote forwarding. A non-loopback server bind also depends on its GatewayPorts policy.","forwarding.html#remote-reverse-tcp-forwarding","reverse tcp"],
  ["forwarding","supported","Give a SOCKS-aware app access to approved services","Use SPT as a local dynamic SOCKS or HTTP CONNECT proxy for an application you control.","Configure the application to use that proxy. This does not route all machine traffic.","forwarding.html#dynamic-socks-and-http-connect-proxy","SOCKS5 HTTP proxy ACL"],
  ["forwarding","conditional","Forward UDP through an SSH2 connection","UDP forwarding under SSH2 is supported, but not as a native OpenSSH UDP channel.","Use a compatible relay/helper for the selected SSH2 UDP mode. A plain SSH server alone is not enough.","forwarding.html#ssh2-udp-modes","UDP dns datagrams relay"],
  ["forwarding","conditional","Forward a UNIX-domain socket","An SSH2 profile can forward local and remote UNIX-domain sockets.","Use a Unix client and a peer that supports the relevant OpenSSH streamlocal extension. SPT rejects these forwards on Windows and SSH3.","forwarding.html#unix-domain-socket-forwarding","UDS unix sockets streamlocal"],
  ["forwarding","supported","Reach your own RDP or VNC desktop","SPT can carry the desktop protocol as a local TCP forward.","Use your usual RDP or VNC client. SPT does not render a desktop itself.","use-cases.html#rdp--vnc-over-a-tunnel","Windows Remote Desktop VNC"],
  ["connection","conditional","Reach a private service via approved jump hosts","An SSH2 profile can chain through intermediate SSH peers.","Each hop needs an authorized account, a trust policy and a route to the next peer.","forwarding.html#multi-hop-and-jump-host-chains","bastion ProxyJump multi-hop"],
  ["connection","supported","Recover after a network interruption","The supervisor reconnects with backoff and jitter; configure liveness and health checks for the profile.","An existing application TCP session may still break. Test what the application does after reconnect.","resilience.html#end-to-end-failure-flow","reconnect resilience network dropout keepalive"],
  ["connection","conditional","Fail over to another SSH endpoint","SPT can try configured alternate endpoints when the primary fails.","Make sure the fallback peers accept the appropriate credentials and trust policy and can reach the same target service.","resilience.html#endpoint-failover","high availability HA standby"],
  ["connection","supported","Use an existing OpenSSH server","The production SSH2 path interoperates with compatible OpenSSH peers without an SPT server component.","The server must permit the chosen authentication and forwarding operations.","transports.html#when-to-use-ssh2","OpenSSH SSH2 Linux"],
  ["connection","conditional","Pilot SSH3 with your own compatible peer","The SSH3 backend can be piloted on a supported peer, but the project marks it experimental.","Use a compatible SSH3/RTH3 peer and a build with the feature; prefer SSH2 if you need non-experimental operation.","transports.html#ssh3-backend-experimental","SSH3 QUIC RTH3 preview"],
  ["connection","supported","Enforce SSH host identity","SPT supports strict known_hosts verification and SHA-256 host-key pins.","Provision the trusted host key or fingerprint via a trusted channel before unattended deployment.","trust.html#ssh2-host-key-verification","host verification key pinning known_hosts"],
  ["deployment","supported","Keep a tunnel running under Linux systemd","SPT has systemd service integration and can be supervised after reboot.","Review the service account, config and credential access before enabling it.","service.html#systemd-linux","Linux server daemon boot"],
  ["deployment","supported","Start tunnels with macOS launchd","SPT supports launchd with a system daemon or a per-user agent.","Choose the intended installation scope; packaged macOS releases target Apple Silicon.","service.html#launchd-macos","Mac Apple Silicon LaunchAgent LaunchDaemon"],
  ["deployment","supported","Run as a machine-wide Windows service","The Windows SCM backend can supervise SPT as a system service.","Service registration requires admin rights. Configure the service account and its access to secrets separately from the interactive user.","service.html#windows-scm","Windows Service Control Manager"],
  ["deployment","supported","Run under my Windows user at logon","SPT supports using Task Scheduler for a current-user install.","Choose the per-user service route; it is not the same as a machine-wide SCM service.","service.html#task-scheduler-windows","Windows scheduler user session"],
  ["deployment","conditional","Deploy using Docker Compose","SPT has a published container image and a documented Compose setup.","Supply config and credentials at runtime. The image has no desktop OS keychain service.","docker.html#running-with-docker-compose","Docker container volumes compose"],
  ["deployment","conditional","Mount an authorized SFTP share as a Windows drive","SPT documents a Windows SFTP mount backend.","Use a build with its Windows mount feature and install Dokany2. A plain SSH forward does not create a drive.","forwarding.html#sftp-and-ftp-translator","Dokany Dokan mount-winfsp Windows SFTP filesystem"],
  ["visibility","supported","Scrape tunnel metrics with Prometheus","SPT exposes Prometheus-format metrics for its own tunnel runtime.","Enable the endpoint, restrict its listener, and configure your collector to scrape it.","observability.html#metrics","monitoring dashboards exporter"],
  ["visibility","conditional","Send signals to an OpenTelemetry collector","SPT documents OTLP log and metric export.","Verify the installed binary has the OTLP build feature and configure a compatible collector.","observability.html#metrics","OTLP OpenTelemetry tracing metrics"],
  ["visibility","supported","Read status as structured data","SPT offers CLI status output and status snapshots for supervised profiles.","An active run writes the current status. This is not a GUI monitoring service.","observability.html#the-status-snapshot","JSON automation status spt tunnel status"],
  ["visibility","conditional","Monitor an SPT instance via SNMPv3","SPT documents an in-process SNMPv3 agent and traps.","Configure the listener and credentials or trap sinks explicitly; plan for SNMPv3 rather than assuming v1/v2c.","observability.html#snmp","SNMP USM traps"],
  ["access","supported","Authenticate using an OpenSSH user certificate","SSH2 public-key auth can use an OpenSSH certificate alongside a key.","Provision the matching key and certificate. The peer must trust the issuing CA.","authentication.html#openssh-user-certificates","SSH CA cert public key"],
  ["access","conditional","Keep secrets out of TOML using the OS keychain","Secret references can resolve through an available native keychain.","Verify the SPT process account can access it. Headless Linux without Secret Service needs another backend such as the vault.","secrets.html#keychain-backend","keyring Linux headless vault secrets"],
  ["access","conditional","Use Kerberos login from Unix","SPT documents GSSAPI/Kerberos authentication for SSH2 on Unix.","Enable the relevant capability and provide a working Kerberos environment and accepting peer.","authentication.html#gssapi-and-kerberos-unix","GSSAPI Unix Active Directory realm"],
  ["access","conditional","Use Windows integrated authentication","SPT documents SSPI Negotiate for SSH2 on Windows.","Enable the SSPI capability and validate the server and domain policy for the selected mechanism.","authentication.html#sspi-and-negotiate-windows","SSPI Windows Negotiate Active Directory"],
  ["limits","gap","Route every program over an IP-layer VPN","SPT provides individually configured forwards and local proxies rather than a whole-device network interface.","Use a VPN or subnet-routing tool if applications need transparent system-wide routing.","comparison.html#vs-sshuttle","VPN subnet routing TUN WireGuard"],
  ["limits","gap","Get a native Windows desktop SSH GUI","SPT is a CLI with a terminal configuration wizard, not a native desktop SSH client.","If a graphical SSH/SFTP client with GUI forwarding is the requirement, compare Bitvise SSH Client.","tui.html","GUI desktop file browser Bitvise SSH Client","https://bitvise.com/ssh-client"],
  ["limits","gap","Replace a general-purpose SSH2/SFTP server","SPT normally connects to an existing peer. Its optional experimental SSH3 responder is not an OpenSSH replacement.","Choose an SSH server such as OpenSSH, or consider Bitvise SSH Server on Windows.","transports.html#when-not-to-use-ssh3","SSH SFTP server host OpenSSH Bitvise SSH Server","https://bitvise.com/ssh-server"],
  ["limits","gap","Install an official native package on an Intel Mac","The official macOS package matrix targets Apple Silicon, not Intel.","If an officially published Intel binary is required, SPT is not a fit. A source build is not the same as a supported release artifact.","installation.html#supported-platforms","Intel macOS x86_64 apple darwin"],
];

export const scenarios = Object.freeze(catalog.map(
  ([category, verdict, title, detail, requirement, source, tags, alternative], i) =>
    Object.freeze({ id: i + 1, category, verdict, title, detail, requirement, source, tags, alternative }),
));

export function findScenarios({ query = '', category = '', verdict = '' } = {}) {
  const tokens = query.toLowerCase().trim().split(/\s+/).filter(Boolean);
  return scenarios.filter((s) => {
    if ((category && s.category !== category) || (verdict && s.verdict !== verdict)) return false;
    const haystack = [
      categories[s.category], verdicts[s.verdict], s.title, s.detail, s.requirement, s.tags,
    ].join(' ').toLowerCase();
    return tokens.every((token) => haystack.includes(token));
  });
}

export function assess(ids) {
  const chosen = scenarios.filter((s) => ids.has(s.id));
  const counts = { supported: 0, conditional: 0, gap: 0 };
  for (const scenario of chosen) counts[scenario.verdict]++;
  const result = counts.gap ? 'gap' : counts.conditional ? 'conditional' : counts.supported ? 'supported' : 'empty';
  return { chosen, counts, result };
}

const labels = {
  gap: 'SPT does not meet every selected requirement.',
  conditional: 'Potential fit. Review the prerequisites before deploying.',
  supported: 'SPT supports the selected requirements.',
  empty: 'No requirements selected.',
};

function element(tag, str, className) {
  const node = document.createElement(tag);
  if (str) node.textContent = str;
  if (className) node.className = className;
  return node;
}

function sourceLink(name, url) {
  const link = element('a', name);
  link.href = url;
  return link;
}

function start() {
  const checked = new Set();
  const byId = (id) => document.getElementById(id);
  const search = byId('query');
  const category = byId('category');
  const verdict = byId('verdict');
  const results = byId('results');
  const picks = byId('picks');
  const clear = byId('clear');

  function populate(select, options) {
    for (const [value, name] of Object.entries(options)) {
      const row = element('option', name);
      row.value = value;
      select.append(row);
    }
  }

  function showAssessment() {
    const { chosen, counts, result } = assess(checked);
    const summary = Object.entries(counts).filter(([, count]) => count)
      .map(([key, count]) => count + ' ' + verdicts[key].toLowerCase());
    byId('assessment-status').textContent = labels[result] +
      (summary.length ? ' ' + summary.join(' · ') + '.' : '');
    clear.disabled = !chosen.length;
    picks.replaceChildren();
    for (const item of chosen) {
      const row = element('li');
      const badge = element('span', verdicts[item.verdict], 'badge');
      badge.dataset.verdict = item.verdict;
      const title = element('span', item.title);
      const remove = element('button', 'Remove', 'quiet');
      remove.type = 'button';
      remove.setAttribute('aria-label', 'Remove requirement: ' + item.title);
      remove.addEventListener('click', () => {
        checked.delete(item.id);
        showAssessment();
        const cardButton = byId('require-' + item.id);
        if (cardButton) cardButton.focus();
        else search.focus();
      });
      const description = element('div');
      description.append(title, element('br'), badge);
      row.append(description, remove);
      picks.append(row);
    }
    for (const button of results.querySelectorAll('button[data-require]')) {
      button.setAttribute('aria-pressed', String(checked.has(Number(button.dataset.require))));
    }
  }

  function renderCatalog() {
    const filtered = findScenarios({ query: search.value, category: category.value, verdict: verdict.value });
    byId('count').textContent = 'Showing ' + filtered.length + ' of ' + scenarios.length + ' scenarios.';
    results.replaceChildren();
    if (!filtered.length) results.append(element('p', 'No scenarios match. Clear a filter or try a shorter search.'));
    for (const item of filtered) {
      const card = element('article', '', 'card');
      const meta = element('div', '', 'meta');
      const label = String(item.id).padStart(2, '0') + ' / ' + categories[item.category];
      const badge = element('span', verdicts[item.verdict], 'badge');
      badge.dataset.verdict = item.verdict;
      meta.append(element('span', label), badge);
      const actions = element('div', '', 'actions');
      const button = element('button', 'Required for me');
      button.type = 'button';
      button.id = 'require-' + item.id;
      button.dataset.require = String(item.id);
      button.setAttribute('aria-label', 'Required for me: ' + item.title);
      button.setAttribute('aria-pressed', String(checked.has(item.id)));
      button.addEventListener('click', () => {
        if (checked.has(item.id)) checked.delete(item.id);
        else checked.add(item.id);
        showAssessment();
      });
      actions.append(button, sourceLink('Read SPT docs', '../' + item.source));
      if (item.alternative) actions.append(sourceLink('Bitvise reference', item.alternative));
      card.append(meta, element('h3', item.title), element('p', item.detail),
        element('p', item.requirement, 'requirement'), actions);
      results.append(card);
    }
  }

  populate(category, categories);
  populate(verdict, verdicts);
  search.addEventListener('input', renderCatalog);
  category.addEventListener('change', renderCatalog);
  verdict.addEventListener('change', renderCatalog);
  clear.addEventListener('click', () => {
    checked.clear();
    showAssessment();
    search.focus();
  });
  renderCatalog();
  showAssessment();
}

if (typeof document !== 'undefined') start();
