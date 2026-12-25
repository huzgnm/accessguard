# Private staging

[Local lab](../README.en.md#quick-start) · [Runtime settings](reference.md#runtime-settings) · [Service templates](../deploy)

The staging example separates the gateway from an employee support portal. It exercises operator sign-in, a protected web application, account policies and audit history on two privately connected hosts. For a first evaluation use the single-machine lab.

## Services and connections

| Host | Unit | Responsibility |
| --- | --- | --- |
| Gateway | [kemshield-api](../deploy/kemshield-api.service) | Serves the dashboard and API on loopback port 8765. Stores events, settings, policies and audit history in PostgreSQL |
| Gateway | [kemshield-edge](../deploy/kemshield-edge.service) | Runs the compiled proxy on loopback, reads policy snapshots and logs decisions |
| Gateway | [kemshield-link](../deploy/kemshield-link.service) | Maintains two private SSH forwards to the application host |
| Application | [kemportal](../deploy/kemportal.service) | Serves the [employee portal](../lab/portal.py) on loopback port 18082. Stores support tickets in SQLite |

The gateway forwards accepted requests to `127.0.0.1:18082`. The link carries them to the portal's listener on the application host. In the other direction, the portal reaches the gateway API at `127.0.0.1:18765` on the application host. The portal queries the decision endpoint before creating a sign-in session and sends the result back as an application event.

The operator tunnel is separate. On the operator workstation, `http://127.0.0.1:18765` reaches the authenticated dashboard and `https://localhost:19443` reaches the gateway. These ports refer to the workstation while the tunnel is open. The staging browser check uses the gateway certificate supplied by the operator.

## Prerequisites

The files under `deploy/` are templates for administrators. The installation scripts modify system users, service files, packages or running processes. Review the paths and privileges on isolated hosts before using them. The repository contains no provisioned hosts, private keys or passwords.

1. Prepare a Linux gateway with systemd, PostgreSQL 17, Python with `venv`, OpenSSL and curl. The [bootstrap script](../deploy/bootstrap.sh) expects Debian-style PostgreSQL tooling and `/opt/kemshield/requirements.txt`. The gateway executable must be built for the target OS and architecture and installed as `/opt/kemshield/kem-edge` separately.
2. Prepare the application host with Python, systemd and dedicated `kemportal` and `kemlink` users. The [origin initialization template](../deploy/origin-init.sh) expects the forwarding user's public key in `LINK_PUB`. The [portal installer](../deploy/install-portal.sh) expects a generated employee profile and agent environment.
3. Configure the link account on the gateway. Replace `ORIGIN_HOST` in a private copy of the link unit. Supply the identity and independently verified host key files referenced there. Keep the two forwarding endpoints on loopback.
4. Prepare the dashboard build, API source, gateway configuration and local fingerprint files. The [gateway installer](../deploy/install-edge.sh) expects a provisioned database, compiled gateway, working link, operator profiles, agent environment and operator tunnel public key. It restarts services.
5. Use an authenticated, private operator tunnel to check the dashboard, origin health and gateway. Supply the gateway certificate from a trusted channel. Keep `KEM_LOCAL_DEMO` unset.

The [provisioning helper](../scripts/provision.py) creates local profiles, an agent token and a plaintext handoff file in `.runtime/staging/` for a new environment. Run it with the backend virtual environment only in a dedicated, private checkout. It retains existing credentials when `access.txt` is present. It does not set up SSH identities, distribute files or rotate existing accounts.

The optional [upload helper](../scripts/push-edge.sh) relies on an operator-supplied `.runtime/deploy/connect` command. The [tunnel helper](../scripts/tunnel.sh) expects a private console identity and a known-hosts file for the gateway. These files are specific to each installation and are excluded from Git. A clean clone has no access to a running installation.

## Public console

The console can also be opened over HTTPS on port 9443 without a tunnel. [console-nginx.conf](../deploy/console-nginx.conf) is an nginx template for this. The API stays on loopback and the employee portal stays private.

1. Create a certificate and key at `/etc/kemshield/console.crt` and `/etc/kemshield/console.key`. Browsers warn about a self-signed certificate.
2. Add `KEM_ALLOWED_HOSTS=<address>` and `KEM_SECURE_COOKIE=1` to the private `agent.env`, then run the upload helper.
3. Replace `CONSOLE_HOST` in a private copy of the template, install it, run `nginx -t`, reload nginx and open TCP port 9443 in the host firewall.

The proxy returns 404 for `/api/agent/`, sets the client address itself and limits sign-in attempts per address. Anyone can reach the sign-in page, so use long random passwords. Close the port when the demonstration is over.

## Websites and rules

An administrator adds websites under **Website** and rules under **Cho phép & Chặn** on the dashboard. The API stores them in the database and writes `sites.json`. The gateway reloads that file within about a second.

A request for a protected website passes nginx, which terminates TLS, then the gateway on `127.0.0.1:18080`, then the backend address. The gateway checks, in this order:

1. addresses blocked under **Cho phép & Chặn** or by a rate limit
2. custom rules, first match wins, and an allow rule skips the steps below
3. [attack modules](reference.md#attack-modules), which only record when the website's protection is off
4. the access limit
5. the browser check
6. the error limit, after the website has answered

The browser check is off for new websites, because search engines, webhooks and API clients cannot pass it. For locations on the map, build [geo.tsv](reference.md#location-data) in the gateway's working directory, readable by `kemshield`, and restart `kemshield-edge`.

[install-sites.sh](../deploy/install-sites.sh) installs a [publisher](../deploy/sites.py) that runs as root. systemd starts it when `sites.json` changes and every minute. It accepts only domain names from that file, writes one nginx file, restores the old one if `nginx -t` fails, and skips names that another nginx file already serves. Settings in `/etc/kemshield/sites.env`:

| Variable | Meaning |
| --- | --- |
| `AG_CONF` | nginx file to write. Its name should sort last, so an existing website stays the default server |
| `AG_NGINX` | Path of the nginx program |
| `AG_ADDRESS` | Public address shown on the dashboard |
| `AG_CERT_COMMAND` | Command that receives a domain, a web root and an output folder and writes `fullchain.pem` and `privkey.pem`. [cert-aapanel.py](../deploy/cert-aapanel.py) uses the account of an existing aaPanel. Without a certificate the website stays on HTTP |

Loopback, link-local and the firewall's own addresses are refused as backends, so that a dashboard account cannot publish local services. List an exception such as `127.0.0.1:18082` in `KEM_LOCAL_BACKENDS` in `agent.env`. Limit the backend's own firewall to the gateway address, or visitors can go around the gateway.

## Roles and verification

| Account | Scope |
| --- | --- |
| `admin` | Read events and audit history, add or remove policies and update thresholds |
| `viewer` | Read dashboard data and lift IP blocks or account locks. Cannot add policies, remove trust entries or change settings |
| `employee` | Sign in to the sample portal and submit a support ticket |

Dashboard sessions live in the API process for up to eight hours and end on process restart. Use a single API worker with the current session store and event reader. The sample portal keeps its own sessions for one hour. An account lock affects the next sign-in. It does not invalidate a previously issued portal session.

For an acceptance check, verify the following in a dedicated test environment.

- The dashboard prompts for authentication. Its live overview reports PostgreSQL, an active gateway heartbeat and a reachable portal.
- A test employee can sign in, create a ticket, sign out and see the ticket after signing back in.
- A temporary account policy denies a new sign-in. Removing it restores access. The audit log names the operator for both changes.
- A viewer can inspect events and lift a block, and cannot add policies or change settings.

[dashboard/staging.mjs](../dashboard/staging.mjs) automates this scenario using Google Chrome. It reads private local fixtures, can write a support ticket and temporarily changes a live policy. Keep it separate from the local smoke test and CI.

## Operational limits

A forwarded connection can present a loopback source address to the proxy. Do not assume that forwarded test traffic provides distinct original client addresses. Policy checks use the address visible to each component. Use synthetic records for reproducible per-IP examples.

The templates assume private transport, a single gateway, development TLS certificates and a sample application. Before considering a public deployment, establish certificate management, access reviews, log retention, database backup and restore tests, monitoring, incident procedures and independent performance measurements.
